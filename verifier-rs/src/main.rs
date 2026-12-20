//! Native `hivemind-receipts-verify` commands and inputs. The TypeScript CLI has a separate command set.
//! ```text
//!   hivemind-receipts-verify verify <receipt.hvr> --trust <trust.json> [--trust-root <root.cose>] [--checkpoint <file>]
//!       [--disclosure <file.json>] [--tsa-cert <tsa.pem>] [--json]
//!                                                 a format 2 bundle, or a format 1 statement with --checkpoint
//!   hivemind-receipts-verify verify-entry <proof.json> --trust <trust.json> [--trust-root <root.cose>] [--json]
//!   hivemind-receipts-verify equivocation <cp_a.txt> <cp_b.txt> --trust <trust.json> [--trust-root <root.cose>]
//!       [--proof <consistency.json>] [--json]
//!                                                 verify cryptographic equivocation between two signed checkpoints
//!   hivemind-receipts-verify batch-jsonl <requests.jsonl>    one request per nonempty line (see request.rs), one answer per request
//!   hivemind-receipts-verify action-line <record.json>       the public action line of a record, as JSON
//! ```
//! Exit codes:
//!   verify / verify-entry: 0 VERIFIED, 1 FAILED, 3 CANNOT_CHECK, 2 usage/input error.
//!   equivocation:          0 CONSISTENT, 1 EQUIVOCATION_PROVEN, 3 CANNOT_CHECK, 2 INVALID_INPUT / usage error.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hivemind_receipts_verify::action_line::action_line_json;
use hivemind_receipts_verify::equivocation::verify_equivocation;
use hivemind_receipts_verify::note::note_text_from_bytes;
use hivemind_receipts_verify::ojson::{parse, OJson};
use hivemind_receipts_verify::request::{consistency_proof, request_trust, run_request};
use hivemind_receipts_verify::{format_report, set_verifier_build_id_from_bytes, verify_request_json, Report};
use std::io::{BufRead, BufReader, Write};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == format!("--{}", name)).map(|w| w[1].clone())
}

fn args_all(args: &[String], name: &str) -> Vec<String> {
    let flag = format!("--{}", name);
    args.windows(2).filter(|w| w[0] == flag).map(|w| w[1].clone()).collect()
}

fn fail(message: &str) -> ! {
    eprintln!("hivemind-receipts-verify: {}", message);
    std::process::exit(2);
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| fail(&format!("{}: {}", path, e)))
}

fn read_text(path: &str) -> String {
    String::from_utf8(read(path)).unwrap_or_else(|_| fail(&format!("{} is not UTF-8", path)))
}

/// The optional root comes from a local file supplied separately from the trust file.
fn trust_request(args: &[String]) -> Vec<(String, OJson)> {
    let trust_path = arg(args, "trust").unwrap_or_else(|| fail("--trust trust.json is required (verification never trusts the network)"));
    let trust = parse(&read_text(&trust_path)).unwrap_or_else(|e| fail(&format!("{}: {}", trust_path, e)));
    let mut req = vec![("trust".to_string(), trust)];
    if let Some(root) = arg(args, "trust-root") {
        req.push(("trust_roots".into(), OJson::Arr(vec![OJson::Str(URL_SAFE_NO_PAD.encode(read(&root)))])));
    }
    req
}

fn print_report(report: &Report, json: bool) -> ! {
    if json {
        let value: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap_or_default();
        println!("{}", serde_json::to_string_pretty(&value).unwrap_or_default());
    } else {
        println!("{}", format_report(report));
    }
    std::process::exit(match report.verdict.as_str() {
        "VERIFIED" => 0,
        "CANNOT_CHECK" => 3,
        _ => 1,
    });
}

fn std_b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn main() {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Ok(exe_bytes) = std::fs::read(exe_path) {
            set_verifier_build_id_from_bytes(&exe_bytes);
        }
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    match (args.first().map(|s| s.as_str()), args.get(1)) {
        (Some("batch-jsonl"), Some(path)) => {
            let file = std::fs::File::open(path).unwrap_or_else(|e| fail(&format!("{}: {}", path, e)));
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            for line in BufReader::new(file).lines() {
                let line = line.unwrap_or_else(|e| fail(&e.to_string()));
                if line.trim().is_empty() {
                    continue;
                }
                writeln!(out, "{}", verify_request_json(&line)).unwrap_or_else(|e| fail(&e.to_string()));
            }
            out.flush().unwrap_or_else(|e| fail(&e.to_string()));
        }
        (Some("action-line"), Some(path)) => println!("{}", action_line_json(&read_text(path))),
        (Some("verify"), Some(path)) => {
            let mut req = trust_request(&args);
            req.push(("bundle".into(), OJson::Str(std_b64(&read(path)))));
            if let Some(cp) = arg(&args, "checkpoint") {
                // A checkpoint file is a signed note: valid UTF-8, read without repair.
                let text = note_text_from_bytes(&read(&cp), "checkpoint file").unwrap_or_else(|e| fail(&e));
                req.push(("checkpoint".into(), OJson::Str(text)));
            }
            if let Some(d) = arg(&args, "disclosure") {
                let disclosure = parse(&read_text(&d)).unwrap_or_else(|e| fail(&format!("{}: {}", d, e)));
                req.push(("disclosure".into(), disclosure));
            }
            let tsa_certs = args_all(&args, "tsa-cert");
            if !tsa_certs.is_empty() {
                let items = tsa_certs.into_iter().map(|p| OJson::Str(read_text(&p))).collect();
                req.push(("trusted_tsa_certs".into(), OJson::Arr(items)));
            }
            match run_request(&OJson::Obj(req)) {
                Ok(report) => print_report(&report, json),
                Err(e) => fail(&e),
            }
        }
        (Some("verify-entry"), Some(path)) => {
            let mut req = trust_request(&args);
            let proof = parse(&read_text(path)).unwrap_or_else(|e| fail(&format!("{}: {}", path, e)));
            req.push(("entry".into(), proof));
            match run_request(&OJson::Obj(req)) {
                Ok(report) => print_report(&report, json),
                Err(e) => fail(&e),
            }
        }
        (Some("equivocation"), Some(path_a)) => {
            let Some(path_b) = args.get(2) else {
                fail("usage: hivemind-receipts-verify equivocation <cp_a.txt> <cp_b.txt> --trust <trust.json> [--trust-root <root.cose>] [--proof <consistency.json>] [--json]");
            };
            let trust_req = OJson::Obj(trust_request(&args));
            let trust = request_trust(&trust_req).unwrap_or_else(|e| fail(&e));
            let cp_a = note_text_from_bytes(&read(path_a), "checkpoint A").unwrap_or_else(|e| fail(&e));
            let cp_b = note_text_from_bytes(&read(path_b), "checkpoint B").unwrap_or_else(|e| fail(&e));
            let proof = arg(&args, "proof").map(|p| {
                let parsed = parse(&read_text(&p)).unwrap_or_else(|e| fail(&format!("{}: {}", p, e)));
                consistency_proof(Some(&parsed), "consistency proof").unwrap_or_else(|e| fail(&e))
            });
            let report = verify_equivocation(&cp_a, &cp_b, &trust, proof.as_ref());
            if json {
                let value: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap_or_default();
                println!("{}", serde_json::to_string_pretty(&value).unwrap_or_default());
            } else {
                println!("verdict: {} (equivocation_proven={})", report.verdict, report.equivocation_proven);
                if let Some(origin) = &report.origin {
                    println!("origin:  {}", origin);
                }
                println!("reason:  {}", report.reason);
            }
            std::process::exit(match report.verdict {
                "CONSISTENT" => 0,
                "EQUIVOCATION_PROVEN" => 1,
                "CANNOT_CHECK" => 3,
                _ => 2,
            });
        }
        _ => fail("usage: hivemind-receipts-verify verify|verify-entry|equivocation|batch-jsonl|action-line ..."),
    }
}

mod cvm;
use adversarial_compliance_matrix::esperanto;
use cvm::{verify_file, Verdict};
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() < 2 {
        eprintln!("Usage: acm verify <path> [--json] | acm validate-message <path> | acm verify-message <message> <evidence> <origin> <key-id> <public-key-hex>");
        eprintln!();
        eprintln!("Examples:");
        eprintln!("  acm verify test/incident_clean.evkp");
        eprintln!("  acm verify test/incident_7f3a.evkp --json");
        eprintln!("  acm validate-message protocol/examples/analysis.json");
        eprintln!("  acm verify-message <message> <evidence> Gemini-Box <key-id> <public-key-hex>");
        std::process::exit(1);
    }

    let command = &args[1];

    if command == "validate-message" {
        if args.len() != 3 {
            eprintln!("Usage: acm validate-message <message.json>");
            std::process::exit(1);
        }
        let bytes = match std::fs::read(&args[2]) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("Error reading Esperanto message: {error}");
                std::process::exit(2);
            }
        };
        let message = match esperanto::parse_message_json(&bytes) {
            Ok(message) => message,
            Err(error) => {
                eprintln!("Invalid Esperanto JSON: {error}");
                std::process::exit(2);
            }
        };
        if let Err(error) = esperanto::validate_message(&message) {
            eprintln!("Invalid Esperanto message: {error}");
            std::process::exit(2);
        }
        println!("STRUCTURE VALID: Z3 Esperanto v1 message (signature not verified)");
        return;
    }

    if command == "verify-message" {
        if args.len() != 7 {
            eprintln!(
                "Usage: acm verify-message <message> <evidence> <origin> <key-id> <public-key-hex>"
            );
            std::process::exit(1);
        }
        let message_bytes = match std::fs::read(&args[2]) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("Error reading Esperanto message: {error}");
                std::process::exit(2);
            }
        };
        let message = match esperanto::parse_message_json(&message_bytes) {
            Ok(message) => message,
            Err(error) => {
                eprintln!("Invalid Esperanto JSON: {error}");
                std::process::exit(2);
            }
        };
        let evidence = match std::fs::read(&args[3]) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("Error reading evidence: {error}");
                std::process::exit(2);
            }
        };
        let key = match esperanto::verifying_key_from_hex(&args[6]) {
            Ok(key) => key,
            Err(error) => {
                eprintln!("Invalid trusted public key: {error}");
                std::process::exit(2);
            }
        };
        if let Err(error) = esperanto::verify_message(&message, &evidence, &args[4], &args[5], &key)
        {
            eprintln!("Esperanto verification failed: {error}");
            std::process::exit(2);
        }
        println!("VERIFIED: signed Z3 Esperanto v1 message and evidence");
        return;
    }

    if command != "verify" {
        eprintln!("Unknown command: {}", command);
        std::process::exit(1);
    }

    if args.len() < 3 {
        eprintln!("Usage: acm verify <path> [--json]");
        std::process::exit(1);
    }

    let file_path = &args[2];
    let use_json = args.iter().any(|a| a == "--json");

    match verify_file(file_path) {
        Ok(report) => {
            if use_json {
                println!("{}", report.to_json_pretty());
            } else {
                println!("{}", format_report(&report));
            }

            let exit_code = match report.verdict {
                Verdict::Pura => 0,
                Verdict::Vigla => 0,
                Verdict::Poluita => 1,
            };
            std::process::exit(exit_code);
        }
        Err(e) => {
            eprintln!("Error verifying file: {}", e);
            std::process::exit(2);
        }
    }
}

fn format_report(report: &cvm::ComplianceReport) -> String {
    let status_str = format!("0x{:04X}", report.status_code);
    let validity = if report.verdict == cvm::Verdict::Pura {
        "VALID"
    } else {
        "INVALID"
    };

    let mut output = format!("{}: {} [{}]\n", validity, report.message, status_str);
    output.push_str(&format!("  Verdict: {}\n", report.verdict.as_str()));
    output.push_str(&format!("  Incident: {}\n", report.incident_type));
    output.push_str(&format!("  Severity: {}\n", report.severity));
    output.push_str(&format!("  Confidence: {:.2}\n", report.confidence));
    output.push_str(&format!("  Action: {}\n", report.enforcement_action));
    output.push_str(&format!("  Timestamp: {}\n", report.timestamp));
    output
}

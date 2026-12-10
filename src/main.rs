use std::process::exit;

fn main() {
    eprintln!("Usage of yubikey-agent:");
    eprintln!();
    eprintln!("\tyubikey-agent -setup");
    eprintln!();
    eprintln!("\t\tGenerate a new SSH key on the attached YubiKey.");
    eprintln!();
    eprintln!("\tyubikey-agent -l PATH");
    eprintln!();
    eprintln!("\t\tRun the agent, listening on the UNIX socket at PATH.");
    eprintln!();
    exit(1);
}

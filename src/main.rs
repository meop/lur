// stands in for the mdns a host or a network lacks: each job is its own subcommand, run by whatever starts the host's
// services
#![cfg_attr(windows, windows_subsystem = "windows")]

mod addr;
mod dns;
#[cfg(unix)]
mod reflect;
mod respond;

use std::process::ExitCode;

const USAGE: &str = "\
usage: herald <job>

  respond                       answer one-shot mdns queries for this host's name (windows)
  reflect <outside> <inside>... carry address questions for .local names from the networks behind this host's
                                nat, by interface, out to the one it is on, and their answers back in
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["respond"] => {
            respond::run();
            ExitCode::FAILURE
        }
        ["reflect", _, _, ..] => reflect(&args[1..]),
        ["-h" | "--help" | "help"] => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(unix)]
fn reflect(names: &[String]) -> ExitCode {
    if let Err(e) = reflect::run(names) {
        eprintln!("herald: reflect: {e}");
    }
    ExitCode::FAILURE
}

#[cfg(not(unix))]
fn reflect(_: &[String]) -> ExitCode {
    eprintln!("herald: reflect runs on macos and linux");
    ExitCode::from(2)
}

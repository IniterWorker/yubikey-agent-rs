use std::io::Write;
use std::process::exit;

use env_logger::Env;
use yubikey_agent_rs::cli;

fn init_logger(setup: bool) {
    // Setup mode prints user-facing output directly; keep
    // dependency info logs (e.g. "connected to reader") out of the way.
    let default_filter = if setup { "warn" } else { "info" };
    let env = Env::default().default_filter_or(default_filter);
    let mut builder = env_logger::Builder::from_env(env);
    if setup {
        // Setup mode: message only, no timestamp.
        builder.format(|buf, record| writeln!(buf, "{}", record.args()));
    }
    let _ = builder.try_init();
}

fn main() {
    let args = cli::parse();
    init_logger(args.setup);

    if args.setup {
        yubikey_agent_rs::setup::run_setup(&args);
    }

    let Some(socket_path) = args.listen.clone() else {
        eprint!("{}", cli::usage());
        exit(1);
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Failed to start runtime: {e}");
            exit(1);
        }
    };
    if let Err(e) = runtime.block_on(yubikey_agent_rs::agent::run_agent(
        &socket_path,
        args.serial,
        args.slot_ids(),
        args.slot_label_pairs(),
        args.pinentry_program.clone(),
    )) {
        eprintln!("{e:#}");
        exit(1);
    }
}

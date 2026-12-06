fn main() -> std::process::ExitCode {
    // Called by git as gpg.program (GnuPG's options) or gpg.ssh.program
    // (ssh-keygen's -Y), kw acts as that program; otherwise it is kw.
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match keyward::cli::compat::detect(&args) {
        Some(program) => keyward::cli::compat::run(program, &args),
        None => keyward::cli::main(),
    }
}

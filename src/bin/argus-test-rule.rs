//! `argus-test-rule ARGS` is `argus test-rule ARGS`.
use std::os::unix::process::CommandExt;
use std::process::{Command, exit};

fn main() {
    let exe = std::env::current_exe().expect("own path").with_file_name("argus");
    let err = Command::new(&exe).arg("test-rule").args(std::env::args_os().skip(1)).exec();
    eprintln!("argus-test-rule: cannot run {}: {err}", exe.display());
    exit(1);
}

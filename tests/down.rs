//! `checksen --down` as systemd runs it.

#[test]
fn down_only_says_so_and_ends() {
    let folder = std::env::temp_dir();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_checksen"))
        .arg("--down")
        .env_clear()
        // Away from any `.env`, and with a server that isn't there.
        .current_dir(folder)
        .env("TELOXIDE_TOKEN", "123456:NOT-A-REAL-TOKEN")
        .env("TEAM_GROUP", "-77")
        .env("TELEGRAM_API_URL", "http://127.0.0.1:1")
        .output()
        .unwrap();
    let said = [output.stdout, output.stderr].concat();
    let said = String::from_utf8_lossy(&said);
    assert!(!output.status.success());
    assert!(
        said.contains("the local Bot API server doesn't answer"),
        "{said}"
    );
    assert!(!said.contains("starting CheckSen"), "{said}");
    assert!(!said.contains("NOT-A-REAL"), "{said}");
}

//! Every command the family's cli spec gives a right asks it, before
//! anything of it runs (ao-clap `access_test`).

#[cfg(unix)]
#[test]
fn every_declared_right_is_asked() {
    command_spec::access_test::declared_rights_are_asked(env!("CARGO_BIN_EXE_aoex-dnsm"), concat!(env!("CARGO_MANIFEST_DIR"), "/../specs/run/cli/cli.yaml"));
}

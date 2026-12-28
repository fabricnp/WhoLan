mod guard;

uniffi::setup_scaffolding!();

#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

#[uniffi::export]
pub fn local_address(input: String) -> Option<String> {
    guard::normalize_record(&input)
}

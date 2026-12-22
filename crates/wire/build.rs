use std::error::Error;

const PROTO_DIR: &str = "../../proto";

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed={PROTO_DIR}");
    // Compiling the membership schema keeps it valid until something reads it.
    let schemas = protox::compile(["entry.proto", "membership.proto"], [PROTO_DIR])?;
    prost_build::compile_fds(schemas)?;
    Ok(())
}

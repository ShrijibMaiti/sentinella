fn main() -> std::io::Result<()> {
    tonic_prost_build::compile_protos("agent.proto")
}

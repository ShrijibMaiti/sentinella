//! Sends one command to an agent by hand, with the control plane's own identity. The
//! orchestrator does the same through [`Agents::execute`].

use std::error::Error;
use std::path::Path;
use std::sync::Arc;

use sentinella_control_plane::agents::Agents;
use sentinella_control_plane::authorizer::Authorizer;
use sentinella_control_plane::config::Config;
use sentinella_proto::v1::{self, RemediationCmd, ServiceKey};
use sentinella_types::id::service_id;
use sentinella_types::remediation::State;
use sentinella_types::service::Proto;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt::init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let known = ["--interposer", "--non-downgradable"];
    let (dir, fqdn, port, from, to, options) = match &args[..] {
        [dir, fqdn, port, from, to, options @ ..] if options.iter().all(|o| known.contains(o)) => {
            (*dir, *fqdn, *port, *from, *to, options)
        }
        _ => {
            return Err(
                "usage: sentinella-remediate <config-dir> <host> <port> <from> <to> \
                 [--interposer] [--non-downgradable]\n\
                 uses the proxy unless told otherwise\n\
                 states: discovered, staged, hybrid, pqc_preferred, classical_deprecated"
                    .into(),
            )
        }
    };
    let (port, from, to): (u16, State, State) = (port.parse()?, from.parse()?, to.parse()?);
    let config = Config::load(Path::new(dir))?;
    let hosts = &config.scope.manifest().hosts;
    let host = hosts.iter().find(|host| host.fqdn == fqdn);
    let host_id = host.ok_or("that host is not in the scope")?.host_id;

    let command = RemediationCmd {
        // Every run has to name the same remediation, and a service has one at a time.
        remediation_id: service_id(host_id, port, Proto::Tcp).to_string(),
        service: Some(ServiceKey {
            host_id: host_id.to_string(),
            port: port.into(),
            proto: v1::Proto::Tcp.into(),
        }),
        class: match options.contains(&"--interposer") {
            true => v1::RemediationClass::Interposer.into(),
            false => v1::RemediationClass::Proxy.into(),
        },
        from: v1::State::from(from).into(),
        to: v1::State::from(to).into(),
        non_downgradable: options.contains(&"--non-downgradable"),
    };
    let actor = format!("cli:{}", std::env::var("USER").unwrap_or_default());
    let agents = Agents::new(
        Arc::new(Authorizer::new(config.scope)),
        config.ca,
        config.identity,
    );
    let result = agents.execute(&actor, command).await?;
    let state = State::try_from(result.state())?;
    match result.success {
        true => println!("{fqdn}:{port} is now {state}"),
        false => return Err(format!("{fqdn}:{port} is still {state}: {}", result.detail).into()),
    }
    Ok(())
}

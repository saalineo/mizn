use anyhow::{Context, anyhow};
use aya::programs::tc::{NlOptions, TcAttachOptions};
use aya::programs::{LinkOrder, SchedClassifier, TcAttachType, Xdp, XdpFlags, tc};
use aya::{Ebpf, include_bytes_aligned};

pub struct BpfContext {
    pub ebpf: Ebpf,
}

impl BpfContext {
    pub fn load_and_attach(iface: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut bpf = Ebpf::load(include_bytes_aligned!(
            "../../target/bpfel-unknown-none/release/mizn-ebpf"
        ))?;

        let program: &mut Xdp = bpf
            .program_mut("mizn_ebpf")
            .ok_or_else(|| anyhow!("BPF object is missing required XDP program 'mizn_ebpf'"))?
            .try_into()
            .context("BPF program 'mizn_ebpf' has an unexpected type")?;
        eprintln!("[miznd] Loading XDP program");
        program.load()?;
        eprintln!("[miznd] XDP program loaded");
        program.attach(iface, XdpFlags::default())?;
        eprintln!("[miznd] XDP attached");

        // XDP has no egress path. Add a pass-through TC classifier solely to
        // account packets that actually leave this interface.
        let egress: &mut SchedClassifier = bpf
            .program_mut("mizn_tc_egress")
            .ok_or_else(|| anyhow!("BPF object is missing required TC program 'mizn_tc_egress'"))?
            .try_into()
            .context("BPF program 'mizn_tc_egress' has an unexpected type")?;
        eprintln!("[miznd] Loading TC egress program");
        egress.load()?;
        eprintln!("[miznd] TC egress program loaded");
        attach_tc_egress(egress, iface)?;
        eprintln!("[miznd] TC egress attached");

        Ok(Self { ebpf: bpf })
    }
}

fn attach_tc_egress(
    egress: &mut SchedClassifier,
    iface: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Prefer kernel TCX (Linux >= 6.6), which works without `sch_ingress`/`cls_bpf`
    // modules, and fall back to legacy clsact/netlink only when TCX is unsupported.
    match egress.attach_with_options(
        iface,
        TcAttachType::Egress,
        TcAttachOptions::TcxOrder(LinkOrder::default()),
    ) {
        Ok(_) => return Ok(()),
        Err(tcx_err) => {
            eprintln!("[miznd] TCX attach unavailable ({tcx_err}); falling back to clsact netlink");
        }
    }

    match tc::qdisc_add_clsact(iface) {
        Ok(()) => {}
        // Another TC user may already own the clsact qdisc; attaching the
        // classifier below is still valid in that case.
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err).with_context(|| format!("adding clsact qdisc on {iface}"))?,
    }
    egress
        .attach_with_options(
            iface,
            TcAttachType::Egress,
            TcAttachOptions::Netlink(NlOptions::default()),
        )
        .with_context(|| format!("attaching netlink TC egress on {iface}"))?;
    Ok(())
}

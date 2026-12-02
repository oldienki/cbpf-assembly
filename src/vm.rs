use crate::assembler::opcodes::*;
use crate::error::VmError;
use crate::isa::{Ancillary, BPF_MEMWORDS};
use crate::Program;

/// Simulated `sk_buff` metadata for user-space Linux ancillary data evaluation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    pub protocol: u16,
    pub pkt_type: u32,
    pub ifindex: u32,
    pub mark: u32,
    pub queue: u32,
    pub hatype: u32,
    pub rxhash: u32,
    pub cpu: u32,
    pub vlan_tci: Option<u16>,
}

impl PacketMeta {
    fn read_ancillary(&self, k: u32) -> Option<u32> {
        const P: u32 = Ancillary::Protocol.raw_offset();
        const PT: u32 = Ancillary::PktType.raw_offset();
        const IF: u32 = Ancillary::IfIndex.raw_offset();
        const MK: u32 = Ancillary::Mark.raw_offset();
        const QU: u32 = Ancillary::Queue.raw_offset();
        const HT: u32 = Ancillary::HatType.raw_offset();
        const RX: u32 = Ancillary::RxHash.raw_offset();
        const CP: u32 = Ancillary::Cpu.raw_offset();
        const VT: u32 = Ancillary::VlanTag.raw_offset();
        const VP: u32 = Ancillary::VlanTagPresent.raw_offset();

        match k {
            P => Some(self.protocol as u32),
            PT => Some(self.pkt_type),
            IF => Some(self.ifindex),
            MK => Some(self.mark),
            QU => Some(self.queue),
            HT => Some(self.hatype),
            RX => Some(self.rxhash),
            CP => Some(self.cpu),
            VT => Some(self.vlan_tci.unwrap_or(0) as u32),
            VP => Some(u32::from(self.vlan_tci.is_some())),
            _ => None,
        }
    }
}

impl Program {
    /// Executes the compiled cBPF program over a packet slice and `PacketMeta`.
    /// Matches Linux kernel semantics: out-of-bounds packet reads immediately return `Ok(0)` (drop).
    pub fn execute(&self, packet: &[u8], meta: &PacketMeta) -> Result<u32, VmError> {
        let insns = self.as_slice();
        if insns.is_empty() {
            return Err(VmError::EmptyProgram);
        }

        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [0u32; BPF_MEMWORDS];
        let mut pc: usize = 0;

        while let Some(insn) = insns.get(pc) {
            let class = insn.code & 0x07;
            match class {
                BPF_LD | BPF_LDX => {
                    let size = insn.code & 0x18;
                    let mode = insn.code & 0xe0;
                    let val = match mode {
                        BPF_IMM => insn.k,
                        BPF_LEN => packet.len() as u32,
                        BPF_MEM => {
                            let idx = insn.k as usize;
                            *mem.get(idx).ok_or(VmError::InvalidScratchIndex(insn.k as u8))?
                        }
                        BPF_ABS => {
                            if let Some(anc_val) = meta.read_ancillary(insn.k) {
                                anc_val
                            } else {
                                match read_packet(packet, insn.k as usize, size) {
                                    Some(v) => v,
                                    None => return Ok(0),
                                }
                            }
                        }
                        BPF_IND => {
                            let off = match x.checked_add(insn.k) {
                                Some(o) => o as usize,
                                None => return Ok(0),
                            };
                            match read_packet(packet, off, size) {
                                Some(v) => v,
                                None => return Ok(0),
                            }
                        }
                        BPF_MSH => match packet.get(insn.k as usize) {
                            Some(&b) => ((b & 0x0f) as u32) * 4,
                            None => return Ok(0),
                        },
                        _ => return Err(VmError::InvalidOpcode(insn.code)),
                    };

                    if class == BPF_LD {
                        a = val;
                    } else {
                        x = val;
                    }
                    pc += 1;
                }

                BPF_ST => {
                    let idx = insn.k as usize;
                    let slot = mem.get_mut(idx).ok_or(VmError::InvalidScratchIndex(insn.k as u8))?;
                    *slot = a;
                    pc += 1;
                }

                BPF_STX => {
                    let idx = insn.k as usize;
                    let slot = mem.get_mut(idx).ok_or(VmError::InvalidScratchIndex(insn.k as u8))?;
                    *slot = x;
                    pc += 1;
                }

                BPF_ALU => {
                    let op = insn.code & 0xf0;
                    if op == BPF_NEG {
                        a = (-(a as i32)) as u32;
                    } else {
                        let rhs = if (insn.code & 0x08) == BPF_X { x } else { insn.k };
                        a = match op {
                            0x00 => a.wrapping_add(rhs),
                            0x10 => a.wrapping_sub(rhs),
                            0x20 => a.wrapping_mul(rhs),
                            0x30 => {
                                if rhs == 0 {
                                    return Ok(0);
                                }
                                a / rhs
                            }
                            0x40 => a | rhs,
                            0x50 => a & rhs,
                            0x60 => a.wrapping_shl(rhs & 31),
                            0x70 => a.wrapping_shr(rhs & 31),
                            0x90 => {
                                if rhs == 0 {
                                    return Ok(0);
                                }
                                a % rhs
                            }
                            0xa0 => a ^ rhs,
                            _ => return Err(VmError::InvalidOpcode(insn.code)),
                        };
                    }
                    pc += 1;
                }

                BPF_JMP => {
                    let op = insn.code & 0xf0;
                    if op == BPF_JA {
                        pc = pc.saturating_add(1).saturating_add(insn.k as usize);
                    } else {
                        let rhs = if (insn.code & 0x08) == BPF_X { x } else { insn.k };
                        let cond_true = match op {
                            0x10 => a == rhs,
                            0x20 => a > rhs,
                            0x30 => a >= rhs,
                            0x40 => (a & rhs) != 0,
                            _ => return Err(VmError::InvalidOpcode(insn.code)),
                        };
                        let jump = if cond_true { insn.jt } else { insn.jf } as usize;
                        pc += 1 + jump;
                    }
                }

                BPF_RET => {
                    return match insn.code & 0x18 {
                        BPF_K => Ok(insn.k),
                        BPF_A => Ok(a),
                        _ => Err(VmError::InvalidOpcode(insn.code)),
                    };
                }

                BPF_MISC => {
                    match insn.code & 0xf8 {
                        BPF_TAX => x = a,
                        BPF_TXA => a = x,
                        _ => return Err(VmError::InvalidOpcode(insn.code)),
                    }
                    pc += 1;
                }

                _ => return Err(VmError::InvalidOpcode(insn.code)),
            }
        }

        Err(VmError::UnexpectedEndOfProgram)
    }
}

#[inline]
fn read_packet(packet: &[u8], offset: usize, size: u16) -> Option<u32> {
    match size {
        BPF_B => packet.get(offset).map(|&b| b as u32),
        0x08 => {
            let bytes = packet.get(offset..offset + 2)?;
            Some(u16::from_be_bytes([bytes[0], bytes[1]]) as u32)
        }
        BPF_W => {
            let bytes = packet.get(offset..offset + 4)?;
            Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cbpf, Assembler};

    fn build_lan_dns_filter(snaplen: u32) -> Program {
        const PACKET_OUTGOING: u32 = 4;
        const ETH_P_IP: u32 = 0x0800;
        const ETH_P_IPV6: u32 = 0x86DD;
        const ETH_P_8021Q: u32 = 0x8100;
        const IPPROTO_UDP: u32 = 17;

        let code = cbpf! {
            ld   #pkt_type;
            jne  #PACKET_OUTGOING, drop;

            ldh  [12];
            jeq  #ETH_P_IP,    ipv4_plain;
            jeq  #ETH_P_IPV6,  ipv6_plain;
            jne  #ETH_P_8021Q, drop;

            ldh  [16];
            jeq  #ETH_P_IP,    ipv4_vlan;
            jeq  #ETH_P_IPV6,  ipv6_vlan;
            ja   drop;

        ipv4_plain:
            ldb  [23];
            jne  #IPPROTO_UDP, drop;
            ldx  4 * ([14] & 0xf);
            ldh  [x + 14];
            jeq  #53, accept, drop;

        ipv4_vlan:
            ldb  [27];
            jne  #IPPROTO_UDP, drop;
            ldx  4 * ([18] & 0xf);
            ldh  [x + 18];
            jeq  #53, accept, drop;

        ipv6_plain:
            ldb  [20];
            jne  #IPPROTO_UDP, drop;
            ldh  [54];
            jeq  #53, accept, drop;

        ipv6_vlan:
            ldb  [24];
            jne  #IPPROTO_UDP, drop;
            ldh  [58];
            jeq  #53, accept, drop;

        accept:
            ret  #(snaplen);
        drop:
            ret  #0;
        };

        Assembler::compile(&code).expect("filter must compile")
    }

    #[test]
    fn filters_egress_ipv4_and_vlan_dns_responses() {
        let filter = build_lan_dns_filter(1500);

        // 1. Valid IPv4 UDP sport=53 response (Ethernet 14 + IPv4 20 + UDP 8)
        let mut ipv4_dns_resp = [0u8; 42];
        ipv4_dns_resp[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        ipv4_dns_resp[14] = 0x45; // Version 4, IHL = 5 (20 bytes)
        ipv4_dns_resp[23] = 17;   // UDP
        ipv4_dns_resp[34..36].copy_from_slice(&53u16.to_be_bytes()); // sport = 53

        let egress = PacketMeta { pkt_type: 4, ..Default::default() };
        let ingress = PacketMeta { pkt_type: 0, ..Default::default() };

        assert_eq!(filter.execute(&ipv4_dns_resp, &egress), Ok(1500));
        // Client-originated ingress packet on the same port must be dropped
        assert_eq!(filter.execute(&ipv4_dns_resp, &ingress), Ok(0));

        // 2. Valid IPv4 + 802.1Q VLAN (Ethernet 14 + VLAN 4 + IPv4 20 + UDP 8)
        let mut vlan_dns_resp = [0u8; 46];
        vlan_dns_resp[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        vlan_dns_resp[14..16].copy_from_slice(&100u16.to_be_bytes()); // VLAN ID 100
        vlan_dns_resp[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        vlan_dns_resp[18] = 0x45;
        vlan_dns_resp[27] = 17;
        vlan_dns_resp[38..40].copy_from_slice(&53u16.to_be_bytes());

        assert_eq!(filter.execute(&vlan_dns_resp, &egress), Ok(1500));

        // 3. IPv6 UDP sport=53 (Ethernet 14 + IPv6 40 + UDP 8)
        let mut ipv6_dns_resp = [0u8; 62];
        ipv6_dns_resp[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
        ipv6_dns_resp[20] = 17; // Next Header = UDP
        ipv6_dns_resp[54..56].copy_from_slice(&53u16.to_be_bytes());

        assert_eq!(filter.execute(&ipv6_dns_resp, &egress), Ok(1500));

        // 4. Truncated frame (shorter than IPv4 header) must safely drop
        assert_eq!(filter.execute(&ipv4_dns_resp[..20], &egress), Ok(0));
    }

    #[test]
    fn tests_alu_and_scratch_memory() {
        let code = cbpf! {
            ld   #10;
            st   M[0];
            ld   #32;
            ldx  M[0];
            add  x;
            ret  a;
        };
        let prog = Assembler::compile(&code).unwrap();
        assert_eq!(prog.execute(&[], &PacketMeta::default()), Ok(42));
    }
}

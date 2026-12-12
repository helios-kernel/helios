use fearless_simd::prelude::*;
use fearless_simd::{Simd, u8x16, u32x4, u64x2};

use crate::{IpProtocol, Ipv4Address, Ipv6Address};

const SIMD_CHECKSUM_MIN_BYTES: usize = 64;

pub fn internet_checksum(bytes: &[u8]) -> u16 {
    finish_checksum(sum_words(bytes))
}

pub fn ipv4_checksum(header: &[u8]) -> u16 {
    internet_checksum(header)
}

pub fn udp_checksum(
    source: crate::IpAddress,
    destination: crate::IpAddress,
    datagram: &[u8],
) -> u16 {
    match (source, destination) {
        (crate::IpAddress::Ipv4(source), crate::IpAddress::Ipv4(destination)) => finish_checksum(
            ipv4_pseudo_sum(source, destination, IpProtocol::Udp, datagram.len())
                + sum_words(datagram),
        ),
        (crate::IpAddress::Ipv6(source), crate::IpAddress::Ipv6(destination)) => finish_checksum(
            ipv6_pseudo_sum(source, destination, IpProtocol::Udp, datagram.len())
                + sum_words(datagram),
        ),
        _ => panic!("UDP pseudo-header address families must match"),
    }
}

pub fn udp_checksum_valid(
    source: crate::IpAddress,
    destination: crate::IpAddress,
    datagram: &[u8],
) -> bool {
    match (source, destination) {
        (crate::IpAddress::Ipv4(_), crate::IpAddress::Ipv4(_))
            if udp_checksum_field(datagram) == 0 =>
        {
            true
        }
        (crate::IpAddress::Ipv6(_), crate::IpAddress::Ipv6(_))
            if udp_checksum_field(datagram) == 0 =>
        {
            false
        }
        _ => udp_checksum(source, destination, datagram) == 0,
    }
}

pub fn tcpv4_checksum(source: Ipv4Address, destination: Ipv4Address, segment: &[u8]) -> u16 {
    finish_checksum(
        ipv4_pseudo_sum(source, destination, IpProtocol::Tcp, segment.len()) + sum_words(segment),
    )
}

pub fn tcpv6_checksum(source: Ipv6Address, destination: Ipv6Address, segment: &[u8]) -> u16 {
    finish_checksum(
        ipv6_pseudo_sum(source, destination, IpProtocol::Tcp, segment.len()) + sum_words(segment),
    )
}

pub fn tcp_checksum_valid(
    source: crate::IpAddress,
    destination: crate::IpAddress,
    segment: &[u8],
) -> bool {
    match (source, destination) {
        (crate::IpAddress::Ipv4(source), crate::IpAddress::Ipv4(destination)) => {
            tcpv4_checksum(source, destination, segment) == 0
        }
        (crate::IpAddress::Ipv6(source), crate::IpAddress::Ipv6(destination)) => {
            tcpv6_checksum(source, destination, segment) == 0
        }
        _ => panic!("TCP pseudo-header address families must match"),
    }
}

/// Folded, uninverted pseudo-header sum seeded into the TCP checksum
/// field when transmit checksum offload is negotiated: the device
/// continues the one's-complement sum from `csum_start` and stores the
/// final complement at `csum_offset` (virtio 1.2 §5.1.6.2).
pub fn tcp_pseudo_header_checksum(
    source: crate::IpAddress,
    destination: crate::IpAddress,
    segment_len: usize,
) -> u16 {
    match (source, destination) {
        (crate::IpAddress::Ipv4(source), crate::IpAddress::Ipv4(destination)) => fold_sum(
            ipv4_pseudo_sum(source, destination, IpProtocol::Tcp, segment_len),
        ),
        (crate::IpAddress::Ipv6(source), crate::IpAddress::Ipv6(destination)) => fold_sum(
            ipv6_pseudo_sum(source, destination, IpProtocol::Tcp, segment_len),
        ),
        _ => panic!("TCP pseudo-header address families must match"),
    }
}

/// Folded, uninverted pseudo-header sum for offloaded UDP transmit
/// checksums; see [`tcp_pseudo_header_checksum`].
pub fn udp_pseudo_header_checksum(
    source: crate::IpAddress,
    destination: crate::IpAddress,
    datagram_len: usize,
) -> u16 {
    match (source, destination) {
        (crate::IpAddress::Ipv4(source), crate::IpAddress::Ipv4(destination)) => fold_sum(
            ipv4_pseudo_sum(source, destination, IpProtocol::Udp, datagram_len),
        ),
        (crate::IpAddress::Ipv6(source), crate::IpAddress::Ipv6(destination)) => fold_sum(
            ipv6_pseudo_sum(source, destination, IpProtocol::Udp, datagram_len),
        ),
        _ => panic!("UDP pseudo-header address families must match"),
    }
}

/// Completes a partial transport checksum a device handed over
/// unfinished, and reports whether the completion is consistent with the
/// packet the stack parsed.
///
/// A frame delivered with virtio's `VIRTIO_NET_HDR_F_NEEDS_CSUM` carries
/// no finished checksum: the sender stopped after the pseudo-header sum
/// and left it in the checksum field, expecting whoever takes the frame
/// off the wire to fold the rest of the segment into it. Completing it
/// means storing `C = !fold(sum(segment))` — the sum runs over the field
/// itself, which holds the partial sum `F` — and verifying the result
/// then asks for `fold(P + sum(segment with C in place)) == !0` for the
/// pseudo-header sum `P` this stack computes from the parsed addresses,
/// protocol and length. In one's-complement arithmetic that reduces
/// exactly to `F == P`, because `sum(segment) + C ≡ !0` holds by
/// construction of `C`: completing the checksum can never disagree with
/// itself, and the only thing left to check is whether the sender
/// checksummed the packet the stack is about to deliver.
///
/// So this is that completion, evaluated in closed form. A frame that
/// fails it is one whose length, addresses or protocol do not match what
/// the sender summed, and the caller drops it exactly as it would drop a
/// frame with a bad software checksum.
pub fn partial_transport_checksum_completes(
    source: crate::IpAddress,
    destination: crate::IpAddress,
    protocol: IpProtocol,
    segment: &[u8],
    field_offset: usize,
) -> bool {
    let Some(field) = segment
        .get(field_offset..field_offset + 2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    else {
        return false;
    };
    let pseudo = match (source, destination) {
        (crate::IpAddress::Ipv4(source), crate::IpAddress::Ipv4(destination)) => fold_sum(
            ipv4_pseudo_sum(source, destination, protocol, segment.len()),
        ),
        (crate::IpAddress::Ipv6(source), crate::IpAddress::Ipv6(destination)) => fold_sum(
            ipv6_pseudo_sum(source, destination, protocol, segment.len()),
        ),
        _ => return false,
    };
    // 0x0000 and 0xffff are the same value in one's-complement
    // arithmetic, so compare the difference against zero rather than the
    // two representations against each other.
    matches!(
        fold_sum(u32::from(field) + u32::from(!pseudo)),
        0 | u16::MAX
    )
}

pub fn icmpv6_checksum(source: Ipv6Address, destination: Ipv6Address, message: &[u8]) -> u16 {
    finish_checksum(
        ipv6_pseudo_sum(source, destination, IpProtocol::Icmpv6, message.len())
            + sum_words(message),
    )
}

pub fn icmpv6_checksum_valid(
    source: Ipv6Address,
    destination: Ipv6Address,
    message: &[u8],
) -> bool {
    icmpv6_checksum(source, destination, message) == 0
}

fn udp_checksum_field(datagram: &[u8]) -> u16 {
    if datagram.len() < 8 {
        return 0;
    }
    u16::from_be_bytes([datagram[6], datagram[7]])
}

fn ipv4_pseudo_sum(
    source: Ipv4Address,
    destination: Ipv4Address,
    protocol: IpProtocol,
    payload_len: usize,
) -> u32 {
    assert!(
        payload_len <= u16::MAX as usize,
        "IPv4 payload exceeds pseudo-header length field"
    );
    let mut sum = 0u32;
    sum += sum_words(&source.octets());
    sum += sum_words(&destination.octets());
    sum += u32::from(protocol.number());
    sum += payload_len as u32;
    sum
}

fn ipv6_pseudo_sum(
    source: Ipv6Address,
    destination: Ipv6Address,
    protocol: IpProtocol,
    payload_len: usize,
) -> u32 {
    let payload_len =
        u32::try_from(payload_len).unwrap_or_else(|_| panic!("IPv6 payload exceeds u32 length"));
    let mut sum = 0u32;
    sum += sum_words(&source.octets());
    sum += sum_words(&destination.octets());
    sum += sum_words(&payload_len.to_be_bytes());
    sum += u32::from(protocol.number());
    sum
}

fn sum_words(bytes: &[u8]) -> u32 {
    if bytes.len() < SIMD_CHECKSUM_MIN_BYTES {
        return sum_words_scalar(bytes);
    }
    sum_words_simd(bytes)
}

fn sum_words_scalar(bytes: &[u8]) -> u32 {
    let (words, remainder) = bytes.as_chunks::<2>();
    let mut sum = words
        .iter()
        .map(|&word| u32::from(u16::from_be_bytes(word)))
        .sum::<u32>();
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    sum
}

/// Computes the one's-complement word sum using safe, aligned 16-byte SIMD
/// loads and `fearless_simd` widening pairwise adds (`u32x4` -> `u64x2`).
///
/// The token is chosen statically from [`fearless_simd::Level::baseline`] rather
/// than via `fearless_simd::dispatch!`: `dispatch!` monomorphizes AVX2 and AVX-512
/// paths on x86-64, which would violate the kernel image's zero-VEX/EVEX
/// invariant.
fn sum_words_simd(bytes: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        let neon = fearless_simd::Level::baseline()
            .as_neon()
            .expect("aarch64 +neon baseline provides Neon token");
        sum_words_simd_with(neon, bytes)
    }
    #[cfg(all(
        target_arch = "x86_64",
        target_feature = "sse2",
        target_feature = "fxsr"
    ))]
    {
        let sse2 = fearless_simd::Level::baseline()
            .as_sse2()
            .expect("x86_64 +sse2 +fxsr baseline provides Sse2 token");
        sum_words_simd_with(sse2, bytes)
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(
            target_arch = "x86_64",
            target_feature = "sse2",
            target_feature = "fxsr"
        )
    )))]
    {
        sum_words_simd_with(fearless_simd::Fallback::new(), bytes)
    }
}

#[inline(always)]
fn sum_words_simd_with<S: Simd>(simd: S, bytes: &[u8]) -> u32 {
    // Split into an unaligned prefix, 16-byte-aligned SIMD middle, and tail.
    // Aligned loads let aarch64 `+strict-align` emit `ldp` + `uadalp` and
    // x86-64 legacy SSE2 emit `movdqa` without byte-by-byte lowering.
    let (prefix, middle, suffix) = bytes.as_simd::<16>();
    let mut acc0 = u64x2::splat(simd, 0);
    let mut acc1 = u64x2::splat(simd, 0);

    // Two-way unroll keeps two independent accumulator chains in flight.
    // By RFC 1071 §2(B), one's-complement addition is endianness-invariant up
    // to a single final byte swap, so we accumulate native-endian 32-bit words
    // via `pairwise_widening_add` (`u32x4` -> `u64x2`) with no inner-loop
    // byte shuffles.
    let (pairs, rem) = middle.as_chunks::<2>();
    for &[v0, v1] in pairs {
        let d0: u32x4<S> = u8x16::from_slice(simd, v0.as_array()).bitcast();
        let d1: u32x4<S> = u8x16::from_slice(simd, v1.as_array()).bitcast();
        acc0 += d0.pairwise_widening_add();
        acc1 += d1.pairwise_widening_add();
    }
    for &v in rem {
        let d: u32x4<S> = u8x16::from_slice(simd, v.as_array()).bitcast();
        acc0 += d.pairwise_widening_add();
    }

    let acc = acc0 + acc1;
    let lanes = acc.as_slice();
    let middle_folded =
        fold_sum(u32::from(fold_u64_to_u16(lanes[0])) + u32::from(fold_u64_to_u16(lanes[1])));

    // An odd-length prefix shifts `middle` and `suffix` by one byte relative to
    // big-endian 16-bit word boundaries, flipping whether `middle` needs a byte
    // swap and making `suffix[0]` the low byte of the straddling word.
    let odd_prefix = (prefix.len() & 1) != 0;
    let middle_be = if cfg!(target_endian = "little") ^ odd_prefix {
        middle_folded.swap_bytes()
    } else {
        middle_folded
    };
    let suffix_sum = if odd_prefix {
        match suffix.split_first() {
            Some((&first, rest)) => u32::from(first) + sum_words_scalar(rest),
            None => 0,
        }
    } else {
        sum_words_scalar(suffix)
    };

    u32::from(fold_sum(
        sum_words_scalar(prefix) + u32::from(middle_be) + suffix_sum,
    ))
}

fn fold_u64_to_u16(sum: u64) -> u16 {
    let folded = (sum & 0xffff_ffff) + (sum >> 32);
    let reduced = ((folded & 0xffff_ffff) + (folded >> 32)) as u32;
    fold_sum(reduced)
}

fn finish_checksum(sum: u32) -> u16 {
    !fold_sum(sum)
}

/// Folds a 32-bit one's-complement accumulator to 16 bits without the
/// final complement, as stored for offloaded transmit checksums.
fn fold_sum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
mod tests {
    #[test]
    fn checksum_matches_scalar_reference_for_large_payload() {
        let mut bytes = [0u8; 4097];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = index.wrapping_mul(37).wrapping_add(19) as u8;
        }

        assert_eq!(
            super::finish_checksum(super::sum_words(&bytes)),
            super::finish_checksum(super::sum_words_scalar(&bytes))
        );
    }

    #[test]
    fn simd_checksum_matches_scalar_across_alignments_lengths_and_extremes() {
        let mut storage = alloc::vec![0u8; 4097 + 16];
        for (index, byte) in storage.iter_mut().enumerate() {
            *byte = index.wrapping_mul(37).wrapping_add(19) as u8;
        }

        for align in [0usize, 1, 2, 3, 7, 15] {
            for len in (0..=257).chain([1500, 1501, 4096, 4097]) {
                let slice = &storage[align..align + len];
                let expected = super::finish_checksum(super::sum_words_scalar(slice));
                assert_eq!(
                    super::internet_checksum(slice),
                    expected,
                    "internet_checksum mismatch for align={align} len={len}"
                );
                assert_eq!(
                    super::finish_checksum(super::sum_words_simd(slice)),
                    expected,
                    "sum_words_simd mismatch for align={align} len={len}"
                );
            }
        }

        for fill in [0x00u8, 0xffu8] {
            for len in [64usize, 65, 1500, 65535, 131_072] {
                let buf = alloc::vec![fill; len];
                let expected = super::finish_checksum(super::sum_words_scalar(&buf));
                assert_eq!(
                    super::internet_checksum(&buf),
                    expected,
                    "fill={fill:#x} len={len}"
                );
                assert_eq!(
                    super::internet_checksum(&buf[1..]),
                    super::finish_checksum(super::sum_words_scalar(&buf[1..])),
                    "odd align fill={fill:#x} len={}",
                    len - 1
                );
            }
        }
    }

    /// The closed form
    /// [`super::partial_transport_checksum_completes`] evaluates must
    /// agree with actually finishing the checksum: a segment whose
    /// checksum field holds the pseudo-header sum becomes a segment with
    /// a valid checksum once the sum over the segment is folded in, and
    /// only then.
    #[test]
    fn completing_a_partial_checksum_produces_a_valid_segment() {
        use crate::{IpAddress, IpProtocol, Ipv4Address};

        let source = Ipv4Address::new([192, 0, 2, 20]);
        let destination = Ipv4Address::new([192, 0, 2, 10]);
        let mut segment = [0u8; 64];
        for (index, byte) in segment.iter_mut().enumerate() {
            *byte = index.wrapping_mul(11).wrapping_add(3) as u8;
        }
        let partial = super::tcp_pseudo_header_checksum(
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            segment.len(),
        );
        segment[16..18].copy_from_slice(&partial.to_be_bytes());

        assert!(super::partial_transport_checksum_completes(
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            IpProtocol::Tcp,
            &segment,
            16,
        ));

        // Finish the checksum the way the device asked and the segment
        // verifies in software.
        let completed = super::finish_checksum(super::sum_words(&segment));
        segment[16..18].copy_from_slice(&completed.to_be_bytes());
        assert!(super::tcp_checksum_valid(
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            &segment,
        ));
    }

    #[test]
    fn a_partial_checksum_for_a_different_packet_does_not_complete() {
        use crate::{IpAddress, IpProtocol, Ipv4Address};

        let source = Ipv4Address::new([192, 0, 2, 20]);
        let destination = Ipv4Address::new([192, 0, 2, 10]);
        let mut segment = [0u8; 64];
        let partial = super::tcp_pseudo_header_checksum(
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            segment.len() + 16,
        );
        segment[16..18].copy_from_slice(&partial.to_be_bytes());

        assert!(!super::partial_transport_checksum_completes(
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            IpProtocol::Tcp,
            &segment,
            16,
        ));
    }

    #[test]
    fn a_partial_checksum_field_outside_the_segment_does_not_complete() {
        use crate::{IpAddress, IpProtocol, Ipv4Address};

        let source = Ipv4Address::new([192, 0, 2, 20]);
        let destination = Ipv4Address::new([192, 0, 2, 10]);
        let segment = [0u8; 8];

        assert!(!super::partial_transport_checksum_completes(
            IpAddress::Ipv4(source),
            IpAddress::Ipv4(destination),
            IpProtocol::Tcp,
            &segment,
            16,
        ));
    }
}

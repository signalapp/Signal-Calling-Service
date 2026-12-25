//
// Copyright 2024 Signal Messenger, LLC
// SPDX-License-Identifier: AGPL-3.0-only
//

use std::{
    convert::TryFrom,
    ops::{Range, RangeInclusive},
};

use aes::cipher::KeyInit;
use aes_gcm::{AeadInOut, Aes128Gcm};
use calling_common::{
    CheckedSplitAt, Duration, Instant, U24, Writable, Writer, parse_u16, parse_u24, parse_u32,
    parse_u64, round_up_to_multiple_of,
};
use log::*;
use metrics::event;

use super::{
    EncryptedPacket, OPUS_PAYLOAD_TYPE, VERSION, VP8_PAYLOAD_TYPE,
    nack::{Nack, parse_nack},
    srtp::{Iv, Key, SRTP_AUTH_TAG_LEN, SRTP_IV_LEN, Salt},
    types::*,
};
use crate::{
    rtp::{LossStats, VP9_PAYLOAD_TYPE},
    transportcc as tcc,
};

const RTCP_HEADER_LEN: usize = 8;
const RTCP_RECEIVER_REPORT_BLOCK_LEN: usize = 28;
pub const RTCP_PAYLOAD_TYPE_OFFSET: usize = 1;
const RTCP_SENDER_SSRC_RANGE: Range<usize> = 4..8;
pub const SRTCP_FOOTER_LEN: usize = 4;
pub const RTCP_TYPE_SENDER_REPORT: u8 = 200;
pub const RTCP_TYPE_RECEIVER_REPORT: u8 = 201;
const RTCP_TYPE_EXTENDED_REPORT: u8 = 207;
const RTCP_TYPE_SDES: u8 = 202;
pub const RTCP_TYPE_BYE: u8 = 203;
const SEQNUM_GAP_THRESHOLD: u32 = 500;
const FULL_SEQNUM_GAP_THRESHOLD: u64 = 500;
const FULL_SEQNUM_ROLLOVER_THRESHOLD: u64 = 150;
const RTCP_FORMAT_LOSS_NOTIFICATION: u8 = 15;
pub const RTCP_PAYLOAD_TYPES: RangeInclusive<u8> = 64..=95;
pub const RTCP_TYPE_GENERIC_FEEDBACK: u8 = 205;
pub const RTCP_FORMAT_NACK: u8 = 1;
pub const RTCP_FORMAT_TRANSPORT_CC: u8 = 15;
pub const RTCP_TYPE_SPECIFIC_FEEDBACK: u8 = 206;
pub const RTCP_FORMAT_PLI: u8 = 1;
pub const UPDATE_STATS_INTERVAL: Duration = Duration::from_secs(1);
pub const UPDATE_STATS_INTERVAL_SECS: f64 = 1.0;
/// Matches connection.rs RTCP_REPORT_INTERVAL minus a little to account for RTT
pub const RTCP_REPORT_INTERVAL: Duration = Duration::from_millis(4600);

#[derive(Default, Debug)]
pub struct ControlPacket<'packet> {
    // pub for tests
    pub key_frame_requests: Vec<KeyFrameRequest>,
    // pub for tests
    pub tcc_feedbacks: Vec<&'packet [u8]>,
    pub nacks: Vec<Nack>,
    pub sender_reports: Vec<SenderReport>,
    pub receiver_reports: Vec<ReceiverReport>,
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub struct KeyFrameRequest {
    pub ssrc: Ssrc,
}

impl<'packet> ControlPacket<'packet> {
    // pub for tests
    pub fn parse_and_decrypt_in_place(
        serialized: &'packet mut [u8],
        key: &Key,
        salt: &Salt,
    ) -> Option<Self> {
        if serialized.len() < RTCP_HEADER_LEN + SRTP_AUTH_TAG_LEN + SRTCP_FOOTER_LEN {
            event!("calling.rtp.invalid.rtcp_too_small");
            debug!("RTCP packet too small: {}", serialized.len());
            return None;
        }
        let sender_ssrc = parse_u32(&serialized[RTCP_SENDER_SSRC_RANGE.clone()]);
        let footer = &serialized[(serialized.len() - SRTCP_FOOTER_LEN)..];
        let encrypted = (footer[0] & 0b1000_0000) > 0;
        let srtcp_index = parse_u32(footer) & 0x7FFF_FFFF;

        if encrypted {
            let (cipher, nonce, aad, ciphertext, tag) =
                Self::prepare_for_crypto(serialized, sender_ssrc, srtcp_index, key, salt)?;
            let tag: &[u8; SRTP_AUTH_TAG_LEN] = (&*tag)
                .try_into()
                .expect("tag is SRTP_AUTH_TAG_LEN by construction");
            cipher
                .decrypt_inout_detached((&nonce).into(), &aad, ciphertext.into(), tag.into())
                .ok()?;
        } else {
            // Allow processing unencrypted packets when fuzzing;
            // otherwise we'd have to encrypt all fuzz inputs.
            #[cfg(not(fuzzing))]
            {
                event!("calling.rtp.unencrypted");
                return None;
            }
        }

        let mut incoming = Self::default();

        let len_without_tag_and_footer = serialized.len() - SRTP_AUTH_TAG_LEN - SRTCP_FOOTER_LEN;
        let mut compound_packets = &serialized[..len_without_tag_and_footer];
        while compound_packets.len() >= RtcpHeader::LENGTH {
            let header = RtcpHeader::from_bytes(compound_packets);
            if header.length_in_words == 0 {
                // This could only happen if we received an RTCP packet without a sender_ssrc, which should never happen.
                warn!("Ignoring RTCP packet with expressed len of 0");
                return None;
            }

            let (packet, after_packet) =
                compound_packets.checked_split_at(header.packet_length_in_bytes())?;
            // used by SR, RR, and SDES
            let payload = &packet[RtcpHeader::LENGTH..];
            // used by feedback packets
            let ignore_sender_ssrc_payload = &payload[4..];
            compound_packets = after_packet;
            match (header.payload_type, header.count_or_format) {
                (RTCP_TYPE_SENDER_REPORT, _) => {
                    match SenderReport::from_bytes_after_header(payload, header) {
                        Ok(report) => incoming.sender_reports.push(report),
                        Err(err) => warn!("Failed to parse RTCP sender report: {}", err),
                    }
                }
                (RTCP_TYPE_RECEIVER_REPORT, _) => {
                    match ReceiverReport::from_bytes_after_header(payload, header) {
                        Ok(report) => incoming.receiver_reports.push(report),
                        Err(err) => warn!("Failed to parse RTCP receiver report: {}", err),
                    }
                }
                (RTCP_TYPE_EXTENDED_REPORT, _) => {}
                (RTCP_TYPE_SDES, _) => {}
                (RTCP_TYPE_BYE, _) => {}
                (RTCP_TYPE_SPECIFIC_FEEDBACK, RTCP_FORMAT_LOSS_NOTIFICATION) => {}
                (RTCP_TYPE_GENERIC_FEEDBACK, RTCP_FORMAT_NACK) => {
                    match parse_nack(ignore_sender_ssrc_payload) {
                        Ok(nack) => incoming.nacks.push(nack),
                        Err(err) => warn!("Failed to parse RTCP nack: {}", err),
                    }
                }
                (RTCP_TYPE_GENERIC_FEEDBACK, RTCP_FORMAT_TRANSPORT_CC) => {
                    // We use the unparsed payload here because parsing of the feedback is stateful
                    // (it requires expanding the seqnums), so we pass it into the tcc::Sender instead.
                    incoming.tcc_feedbacks.push(ignore_sender_ssrc_payload);
                }
                (RTCP_TYPE_SPECIFIC_FEEDBACK, RTCP_FORMAT_PLI) => {
                    // PLI See https://tools.ietf.org/html/rfc4585
                    if ignore_sender_ssrc_payload.len() < 4 {
                        warn!("RTCP PLI is too small.");
                        return None;
                    }
                    let ssrc = parse_u32(&ignore_sender_ssrc_payload[0..4]);
                    incoming.key_frame_requests.push(KeyFrameRequest { ssrc });
                }
                _ => {
                    warn!(
                        "Got unexpected RTCP: ({}, {})",
                        header.payload_type, header.count_or_format
                    );
                }
            }
        }
        Some(incoming)
    }

    // pub for tests
    #[allow(clippy::too_many_arguments)]
    pub fn serialize_and_encrypt(
        pt: u8,
        count_or_format: u8,
        is_padded: bool,
        sender_ssrc: Ssrc,
        payload_writer: impl Writer,
        srtcp_index: u32,
        key: &Key,
        salt: &Salt,
    ) -> Option<Vec<u8>> {
        let payload_len = payload_writer.written_len();
        let padded_payload_len = round_up_to_multiple_of::<4>(payload_len);
        // RTCP counts 32-bit words minus one, leaving the sender SSRC and padded payload.
        let length_in_words = (1 + padded_payload_len / 4) as u16;
        let header = RtcpHeader::new(is_padded, count_or_format, pt, length_in_words);
        let packet_len =
            RTCP_HEADER_LEN + padded_payload_len + SRTP_AUTH_TAG_LEN + SRTCP_FOOTER_LEN;

        let mut serialized = Vec::with_capacity(packet_len);
        header.write(&mut serialized);
        sender_ssrc.write(&mut serialized);
        payload_writer.write(&mut serialized);
        assert_eq!(serialized.len(), RTCP_HEADER_LEN + payload_len);

        // Zero-fill padding and leave room for the authentication tag and footer.
        serialized.resize(packet_len, 0);

        Self::encrypt(serialized, sender_ssrc, srtcp_index, key, salt)
    }

    // Encrypts an SRTP packet. Packet should have space for SRTP tag and footer already
    pub fn encrypt(
        mut packet: Vec<u8>,
        sender_ssrc: Ssrc,
        srtcp_index: u32,
        key: &Key,
        salt: &Salt,
    ) -> Option<Vec<u8>> {
        let packet_len = packet.len();
        packet[packet_len - SRTCP_FOOTER_LEN..]
            .copy_from_slice(&(srtcp_index | 0x80000000/* "encrypted" */).to_be_bytes());
        let (cipher, nonce, aad, plaintext, tag) =
            Self::prepare_for_crypto(&mut packet, sender_ssrc, srtcp_index, key, salt)?;
        let computed_tag = cipher
            .encrypt_inout_detached((&nonce).into(), &aad, plaintext.into())
            .ok()?;
        tag.copy_from_slice(&computed_tag);
        Some(packet)
    }

    #[cfg(test)]
    pub fn serialize_and_encrypt_nack(
        sender_ssrc: Ssrc,
        payload_writer: impl Writer,
        srtcp_index: u32,
        key: &Key,
        salt: &Salt,
    ) -> Option<Vec<u8>> {
        ControlPacket::serialize_and_encrypt(
            RTCP_TYPE_GENERIC_FEEDBACK,
            RTCP_FORMAT_NACK,
            false,
            sender_ssrc,
            payload_writer,
            srtcp_index,
            key,
            salt,
        )
    }

    #[cfg(test)]
    pub fn serialize_and_encrypt_acks(
        sender_ssrc: Ssrc,
        payload_writer: impl Writer,
        srtcp_index: u32,
        key: &Key,
        salt: &Salt,
    ) -> Option<Vec<u8>> {
        ControlPacket::serialize_and_encrypt(
            RTCP_TYPE_GENERIC_FEEDBACK,
            RTCP_FORMAT_TRANSPORT_CC,
            false,
            sender_ssrc,
            payload_writer,
            srtcp_index,
            key,
            salt,
        )
    }

    #[cfg(test)]
    pub fn serialize_and_encrypt_pli(
        sender_ssrc: Ssrc,
        payload_writer: impl Writer,
        srtcp_index: u32,
        key: &Key,
        salt: &Salt,
    ) -> Option<Vec<u8>> {
        ControlPacket::serialize_and_encrypt(
            RTCP_TYPE_SPECIFIC_FEEDBACK,
            RTCP_FORMAT_PLI,
            false,
            sender_ssrc,
            payload_writer,
            srtcp_index,
            key,
            salt,
        )
    }
}

impl ControlPacket<'_> {
    #[allow(clippy::type_complexity)]
    fn prepare_for_crypto<'packet>(
        packet: &'packet mut [u8],
        sender_ssrc: Ssrc,
        srtcp_index: u32,
        key: &Key,
        salt: &Salt,
    ) -> Option<(
        Aes128Gcm,
        [u8; SRTP_IV_LEN],
        Vec<u8>,
        &'packet mut [u8],
        &'packet mut [u8],
    )> {
        let (header, payload_plus_tag_plus_footer) = packet.split_at_mut(RTCP_HEADER_LEN);
        let (payload_plus_tag, footer) = payload_plus_tag_plus_footer
            .split_at_mut(payload_plus_tag_plus_footer.len() - SRTCP_FOOTER_LEN);
        let (payload, tag) =
            payload_plus_tag.split_at_mut(payload_plus_tag.len() - SRTP_AUTH_TAG_LEN);
        let iv = rtcp_iv(sender_ssrc, srtcp_index, salt)?;

        let cipher = Aes128Gcm::new((&**key).into());
        let aad = [header, footer].concat();
        Some((cipher, iv, aad, payload, tag))
    }
}

#[allow(clippy::identity_op)]
fn rtcp_iv(sender_ssrc: Ssrc, index: u32, salt: &Salt) -> Option<Iv> {
    if index >= (1 << 31) {
        return None;
    }
    let ssrc = sender_ssrc.to_be_bytes();
    let index = index.to_be_bytes();
    Some([
        0 ^ salt[0],
        0 ^ salt[1],
        ssrc[0] ^ salt[2],
        ssrc[1] ^ salt[3],
        ssrc[2] ^ salt[4],
        ssrc[3] ^ salt[5],
        0 ^ salt[6],
        0 ^ salt[7],
        index[0] ^ salt[8],
        index[1] ^ salt[9],
        index[2] ^ salt[10],
        index[3] ^ salt[11],
    ])
}

fn is_padded_mask(is_padded: bool) -> u8 {
    if is_padded { 0b00100000 } else { 0b0 }
}

// This is almost the same as ControlPacket.
// But it processes the transport-cc feedback into Acks based on previously sent packets.
#[derive(Debug, PartialEq, Eq)]
pub struct ProcessedControlPacket {
    pub key_frame_requests: Vec<KeyFrameRequest>,
    pub acks: Vec<tcc::Ack>,
    pub nacks: Vec<Nack>,
    pub sender_reports: Vec<SenderReport>,
}

#[derive(Debug, PartialEq, Eq)]
struct ReceiveStats {
    max_seqnum: Option<u32>,
    last_reported_max_seqnum: Option<u32>,
    cumulative_loss: u32,
    cumulative_loss_in_last_report: u32,
    last_update_time: Instant,
    last_rtp_timestamp: u32,
    jitter_q4: u32,
}

impl ReceiveStats {
    fn new(now: Instant) -> Self {
        Self {
            max_seqnum: None,
            last_reported_max_seqnum: None,
            cumulative_loss: 0,
            cumulative_loss_in_last_report: 0,
            last_update_time: now,
            last_rtp_timestamp: 0,
            jitter_q4: 0,
        }
    }

    fn loss_pct(&self) -> u8 {
        (256 * self.lost_num_packets_since_last_rr())
            .checked_div(self.expected_num_packets_since_last_rr())
            .unwrap_or(0) as u8
    }

    /// Resets state after sending a report
    fn mark_reported(&mut self) {
        // reset state for tracking loss
        self.last_reported_max_seqnum = self.max_seqnum;
        self.cumulative_loss_in_last_report = self.cumulative_loss;
    }

    fn lost_num_packets_since_last_rr(&self) -> u32 {
        self.cumulative_loss
            .saturating_sub(self.cumulative_loss_in_last_report)
    }

    fn expected_num_packets_since_last_rr(&self) -> u32 {
        let (Some(max_seqnum), Some(last_reported_max_seqnum)) =
            (self.max_seqnum, self.last_reported_max_seqnum)
        else {
            return 0;
        };
        max_seqnum.saturating_sub(last_reported_max_seqnum)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SendStats {
    max_seqnum: Option<u64>,
    cumulative_packets: u32,
    total_payload_bytes: u32,
    last_update_time: Instant,
    last_rtp_timestamp: u32,
    sent_sample_freq: u64,
    updated_since_last_report: bool,
}

impl SendStats {
    pub fn new(now: Instant) -> Self {
        Self {
            max_seqnum: None,
            cumulative_packets: 0,
            total_payload_bytes: 0,
            last_update_time: now,
            last_rtp_timestamp: 0,
            sent_sample_freq: 0,
            updated_since_last_report: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RtcpReportStats {
    last_sender_info: Option<SenderInfo>,
    last_sender_report_time: Instant,
    last_receiver_report_time: Instant,
    last_receiver_report_block: Option<ReportBlock>,
    loss_frac_window_aggregate: u8,
    loss_frac_window_start: Instant,
    loss_frac_window_start_block: Option<ReportBlock>,
}

impl RtcpReportStats {
    fn new(now: Instant) -> Self {
        Self {
            last_sender_info: None,
            last_sender_report_time: now,
            last_receiver_report_time: now,
            last_receiver_report_block: None,
            loss_frac_window_aggregate: 0,
            loss_frac_window_start: now,
            loss_frac_window_start_block: None,
        }
    }
}

/// Records stats about received/sent packets and received/sent reports
pub(super) struct RtcpReportSender {
    /// Stats about packets from client to SFU
    receive_stats: ReceiveStats,
    /// Stats about packets from SFU to receiving clients
    send_stats: SendStats,
    /// Stats about reports from clients to SFU
    received_report_stats: RtcpReportStats,
    /// Stats about reports from SFU to clients
    sent_report_stats: RtcpReportStats,

    rtt_estimate: Option<Duration>,
    rtt_estimate_last_updated: Option<Instant>,
    /// Max loss stats reported by a different connection in the call
    max_receiver_loss_stats: Option<LossStats>,
}

impl RtcpReportSender {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            receive_stats: ReceiveStats::new(now),
            send_stats: SendStats::new(now),
            received_report_stats: RtcpReportStats::new(now),
            sent_report_stats: RtcpReportStats::new(now),

            rtt_estimate: None,
            rtt_estimate_last_updated: None,
            max_receiver_loss_stats: None,
        }
    }

    /// returns the timestamp of when the last receiver report was received
    /// else the time the client was created
    pub(super) fn last_receiver_report_time(&self) -> Instant {
        self.received_report_stats.last_receiver_report_time
    }

    /// Remember SenderInfo to use for later SenderReports.
    ///
    /// `preserves_rtp_timestamps` must be false for streams whose timestamps we rewrite aka
    /// simulcast video.
    pub(super) fn remember_forwarded_sender_info(
        &mut self,
        sender_report: &SenderReport,
        preserves_rtp_timestamps: bool,
        receive_time: Instant,
    ) {
        // ignore older sender reports
        if self
            .received_report_stats
            .last_sender_info
            .as_ref()
            .is_some_and(|info| sender_report.sender_info.ntp_ts <= info.ntp_ts)
        {
            return;
        }

        let mut sender_info = sender_report.sender_info.clone();
        if !preserves_rtp_timestamps {
            sender_info.rtp_ts = self.send_stats.last_rtp_timestamp;
        }

        self.received_report_stats.last_sender_report_time = receive_time;
        self.received_report_stats.last_sender_info = Some(sender_info);
    }

    pub(super) fn remember_received_sender_report(
        &mut self,
        sender_report: SenderReport,
        receive_time: Instant,
    ) {
        // ignore older sender reports
        if self
            .received_report_stats
            .last_sender_info
            .as_ref()
            .is_some_and(|info| sender_report.sender_info.ntp_ts <= info.ntp_ts)
        {
            return;
        }

        self.received_report_stats.last_sender_report_time = receive_time;
        self.received_report_stats.last_sender_info = Some(sender_report.sender_info);
    }

    pub(super) fn remember_report_block(&mut self, report_block: ReportBlock, now: Instant) {
        let restarted = self
            .received_report_stats
            .last_receiver_report_block
            .as_ref()
            .is_some_and(|last_block| {
                maybe_receive_stream_restart(
                    report_block.highest_sequence_num,
                    last_block.highest_sequence_num,
                )
            });
        // RR's may arrive out of order - we prioritize the newest RR, based on highest
        // seqnum reported.
        if let Some(last_block) = self
            .received_report_stats
            .last_receiver_report_block
            .as_ref()
            && report_block.highest_sequence_num < last_block.highest_sequence_num
            && !restarted
        {
            debug!("Ignoring report block due to old highest seqnum");
            return;
        }

        self.remember_stats_for_loss(restarted, &report_block, now);
        self.remember_stats_for_rtt(&report_block, now);
        self.received_report_stats.last_receiver_report_time = now;
        self.received_report_stats.last_receiver_report_block = Some(report_block);
    }

    pub(super) fn update_max_loss_stats(&mut self, loss_stats: Option<LossStats>) {
        self.max_receiver_loss_stats = loss_stats;
    }

    pub(super) fn received_loss_frac_window_aggregate(&self) -> u8 {
        self.received_report_stats.loss_frac_window_aggregate
    }

    fn remember_stats_for_loss(
        &mut self,
        restarted: bool,
        report_block: &ReportBlock,
        now: Instant,
    ) {
        let stats = &mut self.received_report_stats;
        let window_start_block = match stats.loss_frac_window_start_block.as_ref() {
            Some(window_start_block) if !restarted => window_start_block,
            _ => {
                // The first report block only starts the window
                stats.loss_frac_window_aggregate = 0;
                stats.loss_frac_window_start = now;
                stats.loss_frac_window_start_block = Some(report_block.clone());
                return;
            }
        };

        // only update stats if at least one interval has passed to smooth stat spikes
        if now.saturating_duration_since(stats.loss_frac_window_start) < RTCP_REPORT_INTERVAL {
            return;
        }

        let expected = report_block
            .highest_sequence_num
            .saturating_sub(window_start_block.highest_sequence_num);
        let lost = report_block
            .cumulative_loss()
            .saturating_sub(window_start_block.cumulative_loss());
        stats.loss_frac_window_aggregate = (256 * lost)
            .checked_div(expected)
            .unwrap_or(0)
            .min(u8::MAX as u32) as u8;
        stats.loss_frac_window_start = now;
        stats.loss_frac_window_start_block = Some(report_block.clone());
    }

    pub(super) fn cumulative_packets_lost(&self) -> U24 {
        // Negative cumulative loss isn't supported because it can cause problems with WebRTC
        // https://source.chromium.org/chromium/chromium/src/+/main:third_party/webrtc/modules/rtp_rtcp/source/receive_statistics_impl.h;l=91-94;drc=18649971ab02d2f3fc8f360aee2e3c573652b7bd
        const MAX_I24: u32 = (1 << 23) - 1;
        U24::try_from(std::cmp::min(self.receive_stats.cumulative_loss, MAX_I24)).unwrap()
    }

    /// @return the upload loss frac in 255ths and the time of the last sent receiver report
    pub(super) fn upload_loss_frac(&self) -> (u8, Instant) {
        (
            self.receive_stats.loss_pct(),
            self.sent_report_stats.last_receiver_report_time,
        )
    }

    fn remember_stats_for_rtt(&mut self, report_block: &ReportBlock, now: Instant) {
        // DLSR is zero until the receiver has received one of our SenderReports
        if self.sent_report_stats.last_sender_info.is_none()
            || report_block.delay_last_sender_report == 0
        {
            return;
        }

        // if the delay is too large, we assume they have not seen our newest sender report
        let delay = dlsr_to_duration(report_block.delay_last_sender_report);
        let since_last_sender_report =
            now.saturating_duration_since(self.sent_report_stats.last_sender_report_time);
        if delay > since_last_sender_report {
            debug!(
                "remember_stats_for_rtt: Ignoring report block since it refers to an older sender report"
            );
            return;
        }
        let new_rtt_estimate = since_last_sender_report.saturating_sub(delay);

        self.update_rtt_estimate(
            new_rtt_estimate,
            self.received_report_stats.last_receiver_report_time,
            now,
        );
    }

    /// Update the rtt_estimate. Smoothes the changing of RTT estimates. Ages out estimates older than 15 seconds.
    fn update_rtt_estimate(
        &mut self,
        new_rtt_estimate: Duration,
        last_rr_time: Instant,
        now: Instant,
    ) {
        if let Some(old_rtt_estimate) = self.rtt_estimate {
            let estimate_age = now.saturating_duration_since(last_rr_time);
            let weight = UPDATE_STATS_INTERVAL
                .saturating_sub(estimate_age)
                .as_secs_f64()
                / UPDATE_STATS_INTERVAL_SECS;
            self.rtt_estimate = Some(Duration::from_secs_f64(
                weight * old_rtt_estimate.as_secs_f64()
                    + ((1.0 - weight) * new_rtt_estimate.as_secs_f64()),
            ))
        } else {
            self.rtt_estimate = Some(new_rtt_estimate);
        }
        self.rtt_estimate_last_updated = Some(now);
    }

    /// Remembers details about packets being received by the SFU from a client
    pub(super) fn remember_received(
        &mut self,
        seqnum: FullSequenceNumber,
        payload_type: PayloadType,
        rtp_timestamp: u32,
        receive_time: Instant,
    ) {
        let receive_stats = &mut self.receive_stats;
        let seqnum = seqnum as u32;
        if let Some(max_seqnum) = receive_stats.max_seqnum {
            if maybe_receive_stream_restart(seqnum, max_seqnum) {
                // Reset state since the values for the old stream may not be relevant anymore.
                receive_stats.cumulative_loss = 0;
                receive_stats.cumulative_loss_in_last_report = 0;
                receive_stats.max_seqnum = Some(seqnum);
                receive_stats.last_reported_max_seqnum = Some(seqnum.saturating_sub(1));

                receive_stats.last_update_time = receive_time;
                receive_stats.last_rtp_timestamp = rtp_timestamp;
                receive_stats.jitter_q4 = 0;
                return;
            }

            if seqnum > max_seqnum {
                let seqnums_in_gap = seqnum - max_seqnum - 1;
                receive_stats.cumulative_loss =
                    receive_stats.cumulative_loss.saturating_add(seqnums_in_gap);
                receive_stats.max_seqnum = Some(seqnum);

                Self::update_jitter(receive_stats, payload_type, rtp_timestamp, receive_time);

                receive_stats.last_update_time = receive_time;
                receive_stats.last_rtp_timestamp = rtp_timestamp;
            } else {
                receive_stats.cumulative_loss = receive_stats.cumulative_loss.saturating_sub(1);
            }
        } else {
            receive_stats.max_seqnum = Some(seqnum);
            // When we get the first seqnum, make it so we've expected 1 seqnum since "last"
            // even though there hasn't been a last yet.
            receive_stats.last_reported_max_seqnum = Some(seqnum.saturating_sub(1));

            receive_stats.last_update_time = receive_time;
            receive_stats.last_rtp_timestamp = rtp_timestamp;
        }
    }

    /// Remembers details about packets being sent from the SFU to a client
    pub(super) fn remember_sent(&mut self, outgoing: &EncryptedPacket<Vec<u8>>, now: Instant) {
        if outgoing.is_rtx() || outgoing.is_data() {
            return;
        }

        let send_stats = &mut self.send_stats;
        // we want to remember the rtp timestamp so we use it to interpolate a timestamp for an SR
        // even though we may forward out of order, the max_sent_seqnum has the closest timestamp
        let seqnum = outgoing.seqnum();
        if let Some(max_seqnum) = send_stats.max_seqnum {
            // if we think the stream rolled over, keep the stats. In pathological cases, max_seqnum
            // will change between high and low values, but still preserve the stats.
            // In the unfortunate case that we get a high seqnum very delayed, we may
            // trigger the stream restart condition.
            let restarted = maybe_send_stream_restart(seqnum, max_seqnum);
            let rolledover = maybe_stream_rollover(seqnum, max_seqnum);
            if seqnum > max_seqnum || rolledover || restarted {
                send_stats.max_seqnum = Some(seqnum);
                send_stats.last_rtp_timestamp = outgoing.timestamp;
                send_stats.last_update_time = now;
            }
            if restarted && !rolledover {
                send_stats.cumulative_packets = 0;
                send_stats.total_payload_bytes = 0;
            }
        } else {
            send_stats.max_seqnum = Some(seqnum);
            send_stats.last_rtp_timestamp = outgoing.timestamp;
            send_stats.last_update_time = now;
        }

        send_stats.updated_since_last_report = true;
        // the spec is to wrap around these counts
        // must ignore padding bytes (though not padding packets)
        send_stats.cumulative_packets = send_stats.cumulative_packets.wrapping_add(1);
        let net_bytes = (outgoing.payload_size_bytes() as u32)
            .saturating_sub(outgoing.padding_byte_count as u32);
        send_stats.total_payload_bytes = send_stats.total_payload_bytes.wrapping_add(net_bytes);

        if outgoing.is_audio() || outgoing.is_video() {
            send_stats.sent_sample_freq =
                Self::estimate_sample_freq(outgoing.payload_type()) as u64;
        }
    }

    fn estimate_sample_freq(payload_type: PayloadType) -> u32 {
        if payload_type == OPUS_PAYLOAD_TYPE {
            48000
        } else if payload_type == VP8_PAYLOAD_TYPE || payload_type == VP9_PAYLOAD_TYPE {
            90000
        } else {
            warn!(
                "unexpected payload type {}, using payload frequency of 90000",
                payload_type
            );
            90000
        }
    }

    // converts duration to units of RTP timestamp
    fn duration_to_rtp_duration(duration: Duration, sample_freq: u32) -> u32 {
        (duration.as_millis() as u32).saturating_mul(sample_freq) / 1000
    }

    fn update_jitter(
        receive_stats: &mut ReceiveStats,
        payload_type: PayloadType,
        rtp_timestamp: u32,
        receive_time: Instant,
    ) {
        let receive_diff = receive_time.saturating_duration_since(receive_stats.last_update_time);
        let payload_freq_hz = Self::estimate_sample_freq(payload_type);

        // The difference in receive time (interarrival time) converted to the units of the RTP
        // timestamps.
        let receive_diff_rtp = Self::duration_to_rtp_duration(receive_diff, payload_freq_hz);

        // The difference in transmission time represented in the units of RTP timestamps.
        let tx_diff_rtp = (receive_diff_rtp as i64)
            .saturating_sub(rtp_timestamp.saturating_sub(receive_stats.last_rtp_timestamp) as i64)
            .unsigned_abs() as u32;

        // If the jump in timestamp is large, ignore the value to avoid skewing the jitter.
        if tx_diff_rtp < 10 * payload_freq_hz {
            let jitter_diff_q4 = (tx_diff_rtp << 4) as i32 - receive_stats.jitter_q4 as i32;
            receive_stats.jitter_q4 = receive_stats
                .jitter_q4
                .saturating_add_signed((jitter_diff_q4 + 8) >> 4);
        }
    }

    /// Appends a sender report or receiver report to buffer depending on whether
    /// any packets have been forwarded for that SSRC on this endpoint.
    ///
    /// SenderReports will never have a reception block since we never forward media
    /// back to the original sender
    ///
    /// returns (payload type, report count, and num bytes appended to buffer)
    pub(super) fn write_report_block_in_place(
        &mut self,
        ssrc: Ssrc,
        now: Instant,
        buffer: &mut dyn Writable,
    ) -> Option<(u8, u8, usize)> {
        match self.rtcp_report_payload_type()? {
            RTCP_TYPE_SENDER_REPORT => {
                self.write_sender_report_block_in_place(ssrc, now, buffer);
                Some((RTCP_TYPE_SENDER_REPORT, 0u8, SenderInfo::SENDER_INFO_LENGTH))
            }
            RTCP_TYPE_RECEIVER_REPORT => {
                self.write_receiver_report_block_in_place(ssrc, now, buffer);
                Some((
                    RTCP_TYPE_RECEIVER_REPORT,
                    1u8,
                    RTCP_RECEIVER_REPORT_BLOCK_LEN,
                ))
            }
            unknown => {
                warn!("Unexpected report type `{}` when writing report", unknown);
                None
            }
        }
    }

    /// returns the next report's payload type
    pub(super) fn rtcp_report_payload_type(&self) -> Option<u8> {
        if self.send_stats.updated_since_last_report {
            Some(RTCP_TYPE_SENDER_REPORT)
        } else if self.receive_stats.max_seqnum.is_some()
            && self.receive_stats.last_reported_max_seqnum.is_some()
        {
            Some(RTCP_TYPE_RECEIVER_REPORT)
        } else {
            None
        }
    }

    #[cfg(test)]
    fn write_receiver_report_block(&mut self, ssrc: Ssrc, now: Instant) -> Option<Vec<u8>> {
        let mut buffer = Vec::with_capacity(RTCP_RECEIVER_REPORT_BLOCK_LEN);
        match self.rtcp_report_payload_type() {
            Some(RTCP_TYPE_RECEIVER_REPORT) => {
                self.write_receiver_report_block_in_place(ssrc, now, &mut buffer);
                Some(buffer)
            }
            _ => None,
        }
    }

    fn write_receiver_report_block_in_place(
        &mut self,
        ssrc: Ssrc,
        now: Instant,
        out: &mut dyn Writable,
    ) {
        let Some(max_seqnum) = self.receive_stats.max_seqnum else {
            return;
        };

        let total_loss_frac = self.max_receiver_loss_stats.as_ref().map_or(
            // handles case of a solo client or if no other client's reports
            // are being received by the SFU
            self.upload_loss_frac().0,
            |loss_stats| loss_stats.loss_frac,
        );
        let cumulative_loss_i24 = self.cumulative_packets_lost();
        self.receive_stats.mark_reported();

        let interarrival_jitter: u32 = self.receive_stats.jitter_q4 >> 4;

        let (last_sender_report_timestamp, delay_since_last_sender_report) = self
            .received_report_stats
            .last_sender_info
            .as_ref()
            .map_or((0, 0), |info| {
                (
                    get_lsr(info.ntp_ts),
                    calculate_dlsr(self.received_report_stats.last_sender_report_time, now),
                )
            });

        let block = ReportBlock {
            ssrc,
            fraction_loss: total_loss_frac,
            cumulative_loss_count: cumulative_loss_i24,
            highest_sequence_num: max_seqnum,
            jitter: interarrival_jitter,
            last_sender_report: last_sender_report_timestamp,
            delay_last_sender_report: delay_since_last_sender_report,
        };
        (
            ssrc, // sender_ssrc - matches source ssrc since we send a separate report for every SSRC
            ssrc, // source_ssrc
            [total_loss_frac],
            cumulative_loss_i24,
            max_seqnum,
            interarrival_jitter,
            last_sender_report_timestamp,
            delay_since_last_sender_report,
        )
            .write(out);

        self.sent_report_stats.last_receiver_report_time = now;
        self.sent_report_stats.last_receiver_report_block = Some(block);
    }

    /// Creates a SenderReport. Since we never forward media back to the original sender,
    /// there are no reception report blocks.
    fn write_sender_report_block_in_place(
        &mut self,
        ssrc: Ssrc,
        now: Instant,
        buffer: &mut dyn Writable,
    ) {
        // Always write an NTP timestamp of 0 to disable A/V sync
        let ntp_ts = 0;
        let rtp_ts = self
            .received_report_stats
            .last_sender_info
            .as_ref()
            .map_or(self.send_stats.last_rtp_timestamp, |info| info.rtp_ts);
        let packet_count = self.send_stats.cumulative_packets;
        let octet_count = self.send_stats.total_payload_bytes;
        let sender_info = SenderInfo {
            ssrc,
            ntp_ts,
            rtp_ts,
            packet_count,
            octet_count,
        };
        sender_info.write(buffer);

        self.sent_report_stats.last_sender_info = Some(sender_info);
        self.sent_report_stats.last_sender_report_time = now;
        self.send_stats.updated_since_last_report = false;
    }

    /// returns the rtt estimate and when the estimate was last updated
    pub(super) fn rtt_estimate(&self) -> Option<(Duration, Instant)> {
        Some((self.rtt_estimate?, self.rtt_estimate_last_updated?))
    }
}

/// Large seqnum gaps are caused by stream restarts. Use seqnums to guess if there was a
/// stream restart
fn maybe_receive_stream_restart(seqnum: u32, max_seqnum: u32) -> bool {
    seqnum.abs_diff(max_seqnum) > SEQNUM_GAP_THRESHOLD
}

/// Large seqnum gaps are caused by stream restarts. Use seqnums to guess if there was a
/// stream restart
fn maybe_send_stream_restart(seqnum: FullSequenceNumber, max_seqnum: FullSequenceNumber) -> bool {
    seqnum.abs_diff(max_seqnum) > FULL_SEQNUM_GAP_THRESHOLD
}

// stream rollovers happen when the seqnum wraps around. We check for wrap around
// less than a certain gap. Note, there is a VERY small chance that the stream
// has restarted instead of rolledover.
fn maybe_stream_rollover(seqnum: FullSequenceNumber, max_seqnum: FullSequenceNumber) -> bool {
    let delta = seqnum.abs_diff(max_seqnum);
    seqnum < max_seqnum
        && max_seqnum > u64::MAX - delta
        && seqnum < FULL_SEQNUM_ROLLOVER_THRESHOLD
        && u64::MAX - max_seqnum < FULL_SEQNUM_ROLLOVER_THRESHOLD
}

// The middle 32 bits in the NTP timestamp from the most recent RTCP sender report (SR) packet
// from source SSRC_n. If no SR has been received yet, the field is set to zero.
fn get_lsr(last_ntp_timestamp: u64) -> u32 {
    const LSR_MASK: u64 = 0x0000_FFFF_FFFF_0000;
    ((last_ntp_timestamp & LSR_MASK) >> 16) as u32
}

// The delay, expressed in units of 1/2^16 seconds, between receiving the last SR packet from
// source SSRC_n and sending this reception report block.
// If no SR packet has been received yet from SSRC_n, the DLSR field is set to zero.
fn calculate_dlsr(sr_last_received_time: Instant, now: Instant) -> u32 {
    // Max delay representable is 2^16 seconds (a bit over 18 hours). After that, we start
    // to return 0's. 1/2^16 is roughly 0.000015259, which requires nanosecond precision
    // To avoid underflow calculate from duration.as_nanos()/15259
    const NANOS_TO_DELAY_UNIT: u128 = 15259;
    (now.saturating_duration_since(sr_last_received_time)
        .as_nanos()
        / NANOS_TO_DELAY_UNIT)
        .try_into()
        .unwrap_or_default()
}

fn dlsr_to_duration(delay_since_sr: u32) -> Duration {
    const NANOS_TO_DELAY_UNIT: u64 = 15259;
    Duration::from_nanos(delay_since_sr as u64 * NANOS_TO_DELAY_UNIT)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcpHeader {
    has_padding: bool,
    pub count_or_format: u8,
    pub payload_type: u8,
    /// length of the RTCP packet in words, minus the 1-word header
    pub length_in_words: u16,
}

impl RtcpHeader {
    pub const LENGTH: usize = 4;
    const PADDING_MASK: u8 = 0b00100000;
    const RC_MASK: u8 = 0b00011111;
    const PACKET_LENGTH_RANGE: Range<usize> = 2..4;

    pub fn new(
        has_padding: bool,
        count_or_format: u8,
        payload_type: u8,
        length_in_words: u16,
    ) -> Self {
        Self {
            has_padding,
            count_or_format,
            payload_type,
            length_in_words,
        }
    }

    // Parses the following binary format into a RtcpHeader. Note that this is
    // is the common header - the one used by SR, RR, and SDES. SSRCs will be contained
    // in the payload type.
    // See https://datatracker.ietf.org/doc/html/rfc1889#section-6.3.1
    //
    //     0                   1                   2                   3
    //     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |V=2|P|    RC   |   PT=SR=200   |             length            | header
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    fn from_bytes(value: &[u8]) -> Self {
        let has_padding = value[0] & Self::PADDING_MASK > 0;
        let count_or_format = value[0] & Self::RC_MASK;
        let payload_type = value[1];
        let length_in_words = parse_u16(&value[Self::PACKET_LENGTH_RANGE]);

        Self {
            has_padding,
            count_or_format,
            payload_type,
            length_in_words,
        }
    }

    /// Number of bytes in the packet, header & padding included
    pub fn packet_length_in_bytes(&self) -> usize {
        (self.length_in_words as usize + 1) * 4
    }
}

impl Writer for RtcpHeader {
    fn written_len(&self) -> usize {
        Self::LENGTH
    }

    fn write(&self, out: &mut dyn calling_common::Writable) {
        let first_two_bytes = [
            (VERSION << 6) | is_padded_mask(self.has_padding) | self.count_or_format,
            self.payload_type,
        ];
        first_two_bytes.write(out);
        self.length_in_words.write(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportBlock {
    pub ssrc: Ssrc,
    fraction_loss: u8,
    cumulative_loss_count: U24,
    highest_sequence_num: u32,
    jitter: u32,
    // middle 32 bits of last receiver sender reports 64bit NTP TS
    last_sender_report: u32,
    delay_last_sender_report: u32,
}

impl ReportBlock {
    pub const LENGTH: usize = 24;
    const SSRC_RANGE: Range<usize> = 0..4;
    const FRACTION_LOSS_RANGE: usize = 4;
    const CUMULATIVE_LOSS_RANGE: Range<usize> = 5..8;
    const HIGHEST_SEQUENCE_NUMBER_RANGE: Range<usize> = 8..12;
    const INTERARRIVAL_JITTER_RANGE: Range<usize> = 12..16;
    const LAST_SENDER_REPORT_RANGE: Range<usize> = 16..20;
    const DELAY_LAST_SENDER_REPORT_RANGE: Range<usize> = 20..24;

    fn from_bytes(value: &[u8]) -> Result<Self, String> {
        if value.len() < Self::LENGTH {
            return Err("Malformed Report Block: too few bytes".to_owned());
        }

        Ok(Self {
            ssrc: parse_u32(&value[Self::SSRC_RANGE]),
            fraction_loss: value[ReportBlock::FRACTION_LOSS_RANGE],
            cumulative_loss_count: parse_u24(&value[Self::CUMULATIVE_LOSS_RANGE]),
            highest_sequence_num: parse_u32(&value[Self::HIGHEST_SEQUENCE_NUMBER_RANGE]),
            jitter: parse_u32(&value[Self::INTERARRIVAL_JITTER_RANGE]),
            last_sender_report: parse_u32(&value[Self::LAST_SENDER_REPORT_RANGE]),
            delay_last_sender_report: parse_u32(&value[Self::DELAY_LAST_SENDER_REPORT_RANGE]),
        })
    }

    /// Negative cumulative loss counts as no loss
    fn cumulative_loss(&self) -> u32 {
        let value = u32::from(self.cumulative_loss_count);
        if value >= 1 << 23 { 0 } else { value }
    }
}

impl Writer for ReportBlock {
    fn written_len(&self) -> usize {
        Self::LENGTH
    }

    fn write(&self, out: &mut dyn calling_common::Writable) {
        self.ssrc.write(out);
        [self.fraction_loss].write(out);
        self.cumulative_loss_count.write(out);
        self.highest_sequence_num.write(out);
        self.jitter.write(out);
        self.last_sender_report.write(out);
        self.delay_last_sender_report.write(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SenderInfo {
    ssrc: Ssrc,
    ntp_ts: u64,
    rtp_ts: TruncatedTimestamp,
    packet_count: u32,
    octet_count: u32,
}

impl SenderInfo {
    const SENDER_INFO_LENGTH: usize = 24;
    const SSRC_RANGE: Range<usize> = 0..4;
    const NTS_RANGE: Range<usize> = 4..12;
    const RTS_RANGE: Range<usize> = 12..16;
    const SPC_RANGE: Range<usize> = 16..20;
    const SOC_RANGE: Range<usize> = 20..24;

    fn from_bytes(b: &[u8]) -> Self {
        Self {
            ssrc: parse_u32(&b[Self::SSRC_RANGE]),
            ntp_ts: parse_u64(&b[Self::NTS_RANGE]),
            rtp_ts: parse_u32(&b[Self::RTS_RANGE]),
            packet_count: parse_u32(&b[Self::SPC_RANGE]),
            octet_count: parse_u32(&b[Self::SOC_RANGE]),
        }
    }
}

impl Writer for SenderInfo {
    fn written_len(&self) -> usize {
        Self::SENDER_INFO_LENGTH
    }

    fn write(&self, out: &mut dyn calling_common::Writable) {
        self.ssrc.write(out);
        self.ntp_ts.write(out);
        self.rtp_ts.write(out);
        self.packet_count.write(out);
        self.octet_count.write(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderReport {
    header: RtcpHeader,
    sender_info: SenderInfo,
    pub report_blocks: Vec<ReportBlock>,
}

impl SenderReport {
    pub const MIN_LENGTH: usize = RtcpHeader::LENGTH + SenderInfo::SENDER_INFO_LENGTH;
    // Parses the following binary format into a sender report.
    // See https://datatracker.ietf.org/doc/html/rfc1889#section-6.3.1
    //
    //     0                   1                   2                   3
    //     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |V=2|P|    RC   |   PT=SR=200   |             length            | header
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |                         SSRC of sender                        | sender info
    //    +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
    //    |              NTP timestamp, most significant word             |
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |             NTP timestamp, least significant word             |
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |                         RTP timestamp                         |
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |                     sender's packet count                     |
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |                      sender's octet count                     |
    //    +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
    //    |                 SSRC_1 (SSRC of first source)                 | report
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ block
    //    | fraction lost |       cumulative number of packets lost       |   1
    //    -+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |           extended highest sequence number received           |
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |                      interarrival jitter                      |
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |                         last SR (LSR)                         |
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //    |                   delay since last SR (DLSR)                  |
    //    +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
    //    |                 SSRC_2 (SSRC of second source)                | report
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ block
    //    :                               ...                             :   2
    //    +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
    //    |                  profile-specific extensions                  |
    //    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    #[cfg(test)]
    pub fn from_bytes(value: &[u8]) -> Result<Self, String> {
        if value.len() < RtcpHeader::LENGTH + SenderInfo::SENDER_INFO_LENGTH {
            return Err("Malformed Sender Report: too few bytes".to_owned());
        }
        let header = RtcpHeader::from_bytes(value);
        Self::from_bytes_after_header(&value[RtcpHeader::LENGTH..], header)
    }

    fn from_bytes_after_header(value: &[u8], header: RtcpHeader) -> Result<Self, String> {
        if header.payload_type != RTCP_TYPE_SENDER_REPORT {
            return Err(format!(
                "Malformed Sender Report: expected payload type {}, found {}",
                RTCP_TYPE_RECEIVER_REPORT, header.payload_type
            ));
        }
        let header_length = header.length_in_words as usize * 4;
        let minimum_expected_length =
            SenderInfo::SENDER_INFO_LENGTH + header.count_or_format as usize * ReportBlock::LENGTH;
        if header_length < minimum_expected_length || value.len() < header_length {
            return Err(format!(
                "Malformed Sender Report: header_size={}, report_count={}, actual_size={}",
                header_length,
                header.count_or_format,
                value.len()
            ));
        }

        let sender_info = SenderInfo::from_bytes(value);
        let report_count = header.count_or_format.into();
        let mut report_blocks = Vec::with_capacity(report_count);
        let mut bytes_left = &value[SenderInfo::SENDER_INFO_LENGTH..];

        while report_blocks.len() < report_count {
            report_blocks.push(ReportBlock::from_bytes(bytes_left)?);
            bytes_left = &bytes_left[ReportBlock::LENGTH..];
        }

        Ok(Self {
            header,
            sender_info,
            report_blocks,
        })
    }

    pub fn ssrc(&self) -> Ssrc {
        self.sender_info.ssrc
    }
}

impl Writer for SenderReport {
    fn written_len(&self) -> usize {
        self.header.packet_length_in_bytes()
    }

    fn write(&self, out: &mut dyn calling_common::Writable) {
        self.header.write(out);
        self.sender_info.write(out);
        for report in &self.report_blocks {
            report.write(out);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReceiverReport {
    header: RtcpHeader,
    sender_ssrc: Ssrc,
    pub report_blocks: Vec<ReportBlock>,
}

impl ReceiverReport {
    const SSRC_LENGTH: usize = 4;
    const SENDER_SSRC_RANGE: Range<usize> = 0..Self::SSRC_LENGTH;
    pub const MIN_LENGTH: usize = RtcpHeader::LENGTH + Self::SSRC_LENGTH;

    /// Parses binary into ReceiverReport. Format is similar to SenderReport without
    /// the sender info
    #[cfg(test)]
    fn from_bytes(value: &[u8]) -> Result<Self, String> {
        if value.len() < Self::MIN_LENGTH {
            return Err("Malformed Receiver Report: too few bytes".to_owned());
        }
        let header = RtcpHeader::from_bytes(value);
        Self::from_bytes_after_header(&value[RtcpHeader::LENGTH..], header)
    }

    fn from_bytes_after_header(value: &[u8], header: RtcpHeader) -> Result<Self, String> {
        if header.payload_type != RTCP_TYPE_RECEIVER_REPORT {
            return Err(format!(
                "Malformed Receiver Report: expected payload type {}, found {}",
                RTCP_TYPE_RECEIVER_REPORT, header.payload_type
            ));
        }
        let header_length = header.length_in_words as usize * 4;
        let report_count = header.count_or_format.into();
        let minimum_expected_length = Self::SSRC_LENGTH + report_count * ReportBlock::LENGTH;
        if header_length < minimum_expected_length || value.len() < header_length {
            return Err(format!(
                "Malformed Receiver Report: header_size={}, report_count={}, actual_size={}",
                header_length,
                header.count_or_format,
                value.len()
            ));
        }

        let sender_ssrc = parse_u32(&value[Self::SENDER_SSRC_RANGE]);
        let mut report_blocks = Vec::with_capacity(report_count);
        let mut bytes_left = &value[Self::SENDER_SSRC_RANGE.end..];

        while report_blocks.len() < report_count {
            report_blocks.push(ReportBlock::from_bytes(bytes_left)?);
            bytes_left = &bytes_left[ReportBlock::LENGTH..];
        }

        Ok(Self {
            header,
            sender_ssrc,
            report_blocks,
        })
    }

    pub fn ssrc(&self) -> Ssrc {
        self.sender_ssrc
    }
}

#[cfg(test)]
mod test {
    use calling_common::{Duration, Writer};

    use super::*;
    use crate::{call::CLIENT_SERVER_DATA_PAYLOAD_TYPE, rtp::new_srtp_keys};

    #[test]
    fn test_update_stats_interval_matches() {
        assert_eq!(
            UPDATE_STATS_INTERVAL.as_secs_f64(),
            UPDATE_STATS_INTERVAL_SECS
        );
    }

    #[test]
    fn test_parse_rtcp_reports() {
        let report_count: u8 = 2;
        let pt = RTCP_TYPE_SENDER_REPORT;
        let length: u16 = (SenderInfo::SENDER_INFO_LENGTH
            + report_count as usize * ReportBlock::LENGTH)
            .try_into()
            .unwrap();
        let length_in_words = length / 4;
        let raw_header: Vec<u8> = ([0b1000_0000 | report_count, pt], length_in_words).to_vec();
        let parsed_header = RtcpHeader::from_bytes(&raw_header);
        assert_eq!(report_count, parsed_header.count_or_format);
        assert_eq!(pt, parsed_header.payload_type);
        assert_eq!(length_in_words, parsed_header.length_in_words);
        let mut buf = vec![];
        parsed_header.write(&mut buf);
        assert_eq!(buf, raw_header);

        let ssrc: u32 = 10000;
        let ntp: u64 = 1234567898765432;
        let rtp_ts: u32 = 1234567876;
        let packet_count: u32 = 155;
        let octet_count: u32 = 155 * 1500;
        let raw_sender_info: Vec<u8> = (ssrc, ntp, rtp_ts, packet_count, octet_count).to_vec();
        let parsed_sender_info = SenderInfo::from_bytes(&raw_sender_info);
        assert_eq!(ssrc, parsed_sender_info.ssrc);
        assert_eq!(ntp, parsed_sender_info.ntp_ts);
        assert_eq!(rtp_ts, parsed_sender_info.rtp_ts);
        assert_eq!(packet_count, parsed_sender_info.packet_count);
        assert_eq!(octet_count, parsed_sender_info.octet_count);

        let fraction_loss = 0u8;
        let num_lost = U24::from(0);
        let ehsn = 1493824u32;
        let jitter = 10u32;
        let lsr = 123784329u32;
        let dlsr = 6000u32;
        let raw_report: Vec<u8> =
            (ssrc, [fraction_loss], num_lost, ehsn, jitter, lsr, dlsr).to_vec();
        let parsed_report_block = ReportBlock::from_bytes(&raw_report).unwrap();
        assert_eq!(fraction_loss, parsed_report_block.fraction_loss);
        assert_eq!(num_lost, parsed_report_block.cumulative_loss_count);
        assert_eq!(ehsn, parsed_report_block.highest_sequence_num);
        assert_eq!(jitter, parsed_report_block.jitter);
        assert_eq!(lsr, parsed_report_block.last_sender_report);
        assert_eq!(dlsr, parsed_report_block.delay_last_sender_report);

        let raw_sender_report = (
            raw_header.clone(),
            raw_sender_info,
            raw_report.clone(),
            raw_report.clone(),
        )
            .to_vec();
        let parsed_sender_report = SenderReport::from_bytes(&raw_sender_report).unwrap();
        assert_eq!(parsed_header, parsed_sender_report.header);
        assert_eq!(parsed_sender_info, parsed_sender_report.sender_info);
        assert_eq!(
            report_count as usize,
            parsed_sender_report.report_blocks.len()
        );
        assert_eq!(parsed_report_block, parsed_sender_report.report_blocks[0]);
        assert_eq!(parsed_report_block, parsed_sender_report.report_blocks[1]);

        let parsed_sender_report_2 = SenderReport::from_bytes_after_header(
            &raw_sender_report[RtcpHeader::LENGTH..],
            parsed_header.clone(),
        )
        .unwrap();
        assert_eq!(parsed_sender_report, parsed_sender_report_2);

        let report_count: u8 = 2;
        let pt = RTCP_TYPE_RECEIVER_REPORT;
        let length: u16 = (ReceiverReport::MIN_LENGTH - RtcpHeader::LENGTH
            + report_count as usize * ReportBlock::LENGTH)
            .try_into()
            .unwrap();
        let length_in_words = length / 4;
        let rr_header = RtcpHeader {
            payload_type: pt,
            has_padding: false,
            count_or_format: report_count,
            length_in_words,
        };
        let raw_receiver_report =
            (rr_header.clone(), ssrc, raw_report.clone(), raw_report).to_vec();
        let parsed_receiver_report = ReceiverReport::from_bytes(&raw_receiver_report).unwrap();
        assert_eq!(rr_header, parsed_receiver_report.header);
        assert_eq!(ssrc, parsed_receiver_report.ssrc());
        assert_eq!(
            report_count as usize,
            parsed_receiver_report.report_blocks.len()
        );
        assert_eq!(parsed_report_block, parsed_receiver_report.report_blocks[0]);
        assert_eq!(parsed_report_block, parsed_receiver_report.report_blocks[1]);

        let parsed_receiver_report_2 = ReceiverReport::from_bytes_after_header(
            &raw_receiver_report[RtcpHeader::LENGTH..],
            rr_header,
        )
        .unwrap();
        assert_eq!(parsed_receiver_report, parsed_receiver_report_2);
    }

    #[test]
    fn test_receiver_report_sender_packet_loss() {
        let mut receiver_report_sender = RtcpReportSender::new(Instant::now());

        fn expected_bytes(
            ssrc: Ssrc,
            fraction_lost_since_last: u8,
            cumulative_loss: u32,
            max_seqnum: u32,
        ) -> Vec<u8> {
            let interarrival_jitter: u32 = 0;
            let last_sender_report_timestamp: u32 = 0;
            let delay_since_last_sender_report: u32 = 0;

            (
                ssrc,
                ssrc,
                [fraction_lost_since_last],
                U24::try_from(cumulative_loss).unwrap(),
                max_seqnum,
                (
                    interarrival_jitter,
                    last_sender_report_timestamp,
                    delay_since_last_sender_report,
                ),
            )
                .to_vec()
        }

        let ssrc = 123456;
        let now = Instant::now();
        let at = |millis| now + Duration::from_millis(millis);

        // We don't send a report before receiving anything.
        assert_eq!(
            None,
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        // Receiving all packets in order means no loss.
        // We receive all packets at(0) so there is no jitter
        // We write out all report blocks at(5) so the receptions are counted
        for seqnum in 1000..=1004 {
            receiver_report_sender.remember_received(seqnum, OPUS_PAYLOAD_TYPE, 0, at(0));
        }

        assert_eq!(
            Some(expected_bytes(ssrc, 0, 0, 1004)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        // Even if packets are received out of order, if there are no gaps, then there's no loss.
        for seqnum in &[1009, 1005, 1007, 1008, 1010, 1006] {
            receiver_report_sender.remember_received(*seqnum, OPUS_PAYLOAD_TYPE, 0, at(0));
        }

        assert_eq!(
            Some(expected_bytes(ssrc, 0, 0, 1010)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        // Now we lose 1011..=1019
        receiver_report_sender.remember_received(1020, OPUS_PAYLOAD_TYPE, 0, at(0));

        // ... which means that we lost 9 packets (230 / 256).
        assert_eq!(
            Some(expected_bytes(ssrc, 230, 9, 1020)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        // Receiving duplicate packets reduces the cumulative loss
        for _ in 0..4 {
            receiver_report_sender.remember_received(1020, OPUS_PAYLOAD_TYPE, 0, at(0));
        }

        assert_eq!(
            Some(expected_bytes(ssrc, 0, 5, 1020)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        for _ in 0..10 {
            receiver_report_sender.remember_received(1020, OPUS_PAYLOAD_TYPE, 0, at(0));
        }

        // ... but we don't support negative loss.
        assert_eq!(
            Some(expected_bytes(ssrc, 0, 0, 1020)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        // Increase loss again
        receiver_report_sender.remember_received(1050, OPUS_PAYLOAD_TYPE, 0, at(0));

        assert_eq!(
            Some(expected_bytes(ssrc, 247, 29, 1050)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        receiver_report_sender.remember_received(3050, OPUS_PAYLOAD_TYPE, 0, at(0));

        // ... to show that a large increase in seqnums causes the statistics to be reset.
        assert_eq!(
            Some(expected_bytes(ssrc, 0, 0, 3050)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        // Increase loss again
        receiver_report_sender.remember_received(3060, OPUS_PAYLOAD_TYPE, 0, at(0));

        assert_eq!(
            Some(expected_bytes(ssrc, 230, 9, 3060)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        receiver_report_sender.remember_received(0, OPUS_PAYLOAD_TYPE, 0, at(0));

        // ... to show that a large decrease in seqnums causes the statistics to be reset.
        assert_eq!(
            Some(expected_bytes(ssrc, 0, 0, 0)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );
    }

    #[test]
    fn test_receiver_report_sender_max_loss_is_cleared() {
        let mut receiver_report_sender = RtcpReportSender::new(Instant::now());

        fn expected_bytes(
            ssrc: Ssrc,
            fraction_lost_since_last: u8,
            cumulative_loss: u32,
            max_seqnum: u32,
        ) -> Vec<u8> {
            let interarrival_jitter: u32 = 0;
            let last_sender_report_timestamp: u32 = 0;
            let delay_since_last_sender_report: u32 = 0;

            (
                ssrc,
                ssrc,
                [fraction_lost_since_last],
                U24::try_from(cumulative_loss).unwrap(),
                max_seqnum,
                (
                    interarrival_jitter,
                    last_sender_report_timestamp,
                    delay_since_last_sender_report,
                ),
            )
                .to_vec()
        }

        let ssrc = 123456;
        let now = Instant::now();
        let at = |millis| now + Duration::from_millis(millis);

        // The SFU sees no loss on its own inbound stream, so with no receiver stats yet the
        // report carries 0.
        for seqnum in 1000..=1004 {
            receiver_report_sender.remember_received(seqnum, OPUS_PAYLOAD_TYPE, 0, at(0));
        }
        assert_eq!(
            Some(expected_bytes(ssrc, 0, 0, 1004)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(5))
        );

        // A client receiving this stream reports loss, so we forward that to the sender instead
        // of our own inbound measurement.
        receiver_report_sender.update_max_loss_stats(Some(LossStats { loss_frac: 64 }));
        for seqnum in 1005..=1009 {
            receiver_report_sender.remember_received(seqnum, OPUS_PAYLOAD_TYPE, 0, at(0));
        }
        assert_eq!(
            Some(expected_bytes(ssrc, 64, 0, 1009)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(15))
        );

        // Once no receiver has fresh stats for the stream -- they all left the call, or their
        // reports aged out -- fall back to what the SFU measures itself.
        receiver_report_sender.update_max_loss_stats(None);
        for seqnum in 1010..=1014 {
            receiver_report_sender.remember_received(seqnum, OPUS_PAYLOAD_TYPE, 0, at(0));
        }
        assert_eq!(
            Some(expected_bytes(ssrc, 0, 0, 1014)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(25))
        );
    }

    #[test]
    fn test_reported_loss_is_accumulated_over_window() {
        let ssrc = 123456;
        let now = Instant::now();
        let interval = RTCP_REPORT_INTERVAL;
        let step = interval / 50;
        let at = |offset: Duration| now + offset;
        let block = |highest_sequence_num, cumulative_loss: u32, fraction_loss| ReportBlock {
            ssrc,
            fraction_loss,
            cumulative_loss_count: U24::try_from(cumulative_loss).unwrap(),
            highest_sequence_num,
            jitter: 0,
            last_sender_report: 0,
            delay_last_sender_report: 0,
        };

        let mut report_sender = RtcpReportSender::new(now);

        report_sender.remember_report_block(block(1000, 100, 0), at(Duration::from_millis(0)));
        assert_eq!(
            0,
            report_sender.received_loss_frac_window_aggregate(),
            "Always report 0% if unknown window start time (first block)"
        );

        // Report cumulative 10% loss but interval loss of 50%
        for i in 1..50 {
            report_sender.remember_report_block(block(1000 + 10 * i, 100 + i, 128), at(step * i));
        }
        assert_eq!(
            0,
            report_sender.received_loss_frac_window_aggregate(),
            "No loss fracs should be reported without a full interval of data"
        );

        report_sender.remember_report_block(block(1500, 150, 128), at(interval));
        assert_eq!(
            25,
            report_sender.received_loss_frac_window_aggregate(),
            "Have one window of data now. Sent 500 packets, lost 50 for 10% loss == 25 in 1/255 units"
        );

        report_sender.remember_report_block(block(1510, 150, 0), at(interval + step));
        assert_eq!(
            25,
            report_sender.received_loss_frac_window_aggregate(),
            "Value does not update in the middle of a window (smoothing)"
        );

        // Older report blocks are ignored
        report_sender.remember_report_block(block(1400, 500, 255), at(interval + step * 2));
        // Fast forward to the next RTCP REPORT interval
        report_sender.remember_report_block(block(1600, 170, 0), at(interval * 2));
        assert_eq!(
            51,
            report_sender.received_loss_frac_window_aggregate(),
            "New window should be the delta loss. Sent 100 packets, lost 20 for 200% loss == 51 in 1/255 units"
        );

        report_sender.remember_report_block(block(1700, 0xffffff, 0), at(interval * 3));
        assert_eq!(
            0,
            report_sender.received_loss_frac_window_aggregate(),
            "Handle invalid value"
        );

        report_sender.remember_report_block(block(1800, 190, 51), at(interval * 4));
        report_sender.remember_report_block(block(10, 0, 0), at(interval * 4 + step));
        assert_eq!(
            0,
            report_sender.received_loss_frac_window_aggregate(),
            "Restarts should reset window values"
        );

        report_sender.remember_report_block(block(110, 50, 0), at(interval * 5 + step));
        assert_eq!(
            128,
            report_sender.received_loss_frac_window_aggregate(),
            "Restarts successfully count loss"
        );
    }

    #[test]
    fn test_receiver_report_sender_jitter() {
        let mut receiver_report_sender = RtcpReportSender::new(Instant::now());

        fn expected_bytes(ssrc: Ssrc, interarrival_jitter: u32, max_seqnum: u32) -> Vec<u8> {
            let last_sender_report_timestamp: u32 = 0;
            let delay_since_last_sender_report: u32 = 0;

            (
                ssrc,
                ssrc,
                [0u8],
                U24::from(0),
                max_seqnum,
                (
                    interarrival_jitter,
                    last_sender_report_timestamp,
                    delay_since_last_sender_report,
                ),
            )
                .to_vec()
        }

        let ssrc = 123456;

        // Given a 20 ms ptime (50 packets / second) and a sample rate of 48000, RTP timestamps
        // would increment by this amount assuming no other delays.
        let rtp_interval = 48000 / 50;

        let now = Instant::now();
        let at = |millis| now + Duration::from_millis(millis);

        // Receiving all packets at a constant rate means that there's no jitter
        receiver_report_sender.remember_received(10, OPUS_PAYLOAD_TYPE, rtp_interval, at(20));
        receiver_report_sender.remember_received(11, OPUS_PAYLOAD_TYPE, 2 * rtp_interval, at(40));
        receiver_report_sender.remember_received(12, OPUS_PAYLOAD_TYPE, 3 * rtp_interval, at(60));

        assert_eq!(
            Some(expected_bytes(ssrc, 0, 12)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(65))
        );

        // Receiving older packets doesn't update jitter
        receiver_report_sender.remember_received(9, OPUS_PAYLOAD_TYPE, 0, at(85));

        assert_eq!(
            Some(expected_bytes(ssrc, 0, 12)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(90))
        );

        // We were previously expecting packets to be received every 20 ms, but this is received 40
        // ms after the previous one, so there is jitter now.
        receiver_report_sender.remember_received(13, OPUS_PAYLOAD_TYPE, 4 * rtp_interval, at(100));

        // An interarrival jitter of 60 is 1.25 ms in this case. Although WebRTC stores jitter
        // stats with millisecond precision, so shows up as 1 ms. The conversion factor from RTP
        // timestamps to real time is 1 / (48000 / 50 / 20). Sample rate=48000, packets / second =
        // 50, ptime = 20.
        assert_eq!(
            Some(expected_bytes(ssrc, 60, 13)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(105))
        );

        // A large increase in sequence numbers is treated as a stream reset, and the jitter is
        // also reset.
        receiver_report_sender.remember_received(
            1000,
            OPUS_PAYLOAD_TYPE,
            5 * rtp_interval,
            at(120),
        );

        assert_eq!(
            Some(expected_bytes(ssrc, 0, 1000)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(125))
        );
    }

    #[test]
    fn test_receiver_report_sender_jitter_recovery() {
        let mut receiver_report_sender = RtcpReportSender::new(Instant::now());

        fn expected_bytes(ssrc: Ssrc, interarrival_jitter: u32, max_seqnum: u32) -> Vec<u8> {
            let last_sender_report_timestamp: u32 = 0;
            let delay_since_last_sender_report: u32 = 0;

            (
                ssrc,
                ssrc,
                [0u8],
                U24::from(0),
                max_seqnum,
                (
                    interarrival_jitter,
                    last_sender_report_timestamp,
                    delay_since_last_sender_report,
                ),
            )
                .to_vec()
        }

        let ssrc = 123456;

        // Given a 20 ms ptime (50 packets / second) and a sample rate of 48000, RTP timestamps
        // would increment by this amount assuming no other delays.
        let rtp_interval = 48000 / 50;

        let now = Instant::now();
        let at = |millis| now + Duration::from_millis(millis);

        let mut seqnum = 10;
        receiver_report_sender.remember_received(seqnum, OPUS_PAYLOAD_TYPE, rtp_interval, at(20));

        seqnum += 1;
        receiver_report_sender.remember_received(
            seqnum,
            OPUS_PAYLOAD_TYPE,
            2 * rtp_interval,
            at(40),
        );

        seqnum += 1;
        receiver_report_sender.remember_received(
            seqnum,
            OPUS_PAYLOAD_TYPE,
            3 * rtp_interval,
            at(60),
        );

        assert_eq!(
            Some(expected_bytes(ssrc, 0, 12)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(65))
        );

        // Now interarrival time increases to 21 ms and jitter increases.
        let expected_jitter_values = [
            3, 5, 8, 10, 13, 15, 17, 19, 21, 22, 24, 26, 27, 28, 29, 31, 32, 33, 34, 34, 35, 36,
            37, 37, 38, 39, 39, 40, 40, 41, 41, 41, 42, 42, 43, 43, 43, 43, 44, 44, 44, 44, 45, 45,
            45, 45, 45, 45, 45, 46, 46, 46, 46, 46, 46, 46, 46, 46, 46, 46, 47, 47, 47, 47, 47, 47,
            47, 47, 47, 47, 47,
        ];
        let mut time = 60;
        for (i, expected_jitter) in expected_jitter_values.iter().enumerate() {
            time += 21;

            seqnum += 1;

            receiver_report_sender.remember_received(
                seqnum,
                OPUS_PAYLOAD_TYPE,
                (4 + (i as u32)) * rtp_interval,
                at(time),
            );

            assert_eq!(
                Some(expected_bytes(ssrc, *expected_jitter, seqnum as u32)),
                receiver_report_sender.write_receiver_report_block(ssrc, at(time))
            );
        }

        // Then goes back to 20 ms and jitter gradually recovers (trends to 0).
        let i_offset = expected_jitter_values.len();
        let expected_jitter_values = [
            44, 41, 39, 36, 34, 32, 30, 28, 26, 24, 23, 21, 20, 19, 18, 16, 15, 14, 13, 13, 12, 11,
            10, 10, 9, 8, 8, 7, 7, 6, 6, 6, 5, 5, 5, 4, 4,
        ];
        for (i, expected_jitter) in expected_jitter_values.iter().enumerate() {
            time += 20;
            let i = i + i_offset;

            seqnum += 1;

            receiver_report_sender.remember_received(
                seqnum,
                OPUS_PAYLOAD_TYPE,
                (4 + (i as u32)) * rtp_interval,
                at(time),
            );

            assert_eq!(
                Some(expected_bytes(ssrc, *expected_jitter, seqnum as u32)),
                receiver_report_sender.write_receiver_report_block(ssrc, at(time))
            );
        }
    }

    #[test]
    fn test_receiver_report_after_sender_report() {
        let mut receiver_report_sender = RtcpReportSender::new(Instant::now());
        let mut sent = 1;

        fn expected_bytes(
            ssrc: Ssrc,
            interarrival_jitter: u32,
            max_seqnum: u32,
            last_sender_report_timestamp: u32,
            delay_since_last_sender_report: u32,
        ) -> Vec<u8> {
            (
                ssrc,
                ssrc,
                [0u8],
                U24::from(0),
                max_seqnum,
                (
                    interarrival_jitter,
                    last_sender_report_timestamp,
                    delay_since_last_sender_report,
                ),
            )
                .to_vec()
        }

        let ssrc = 123456;

        // Given a 20 ms ptime (50 packets / second) and a sample rate of 48000, RTP timestamps
        // would increment by this amount assuming no other delays.
        let rtp_interval = 48000 / 50;

        let now = Instant::now();
        let at = |millis| now + Duration::from_millis(millis);

        let mut seqnum = 10;
        let mut receive_opus = |ts: Instant| {
            receiver_report_sender.remember_received(
                seqnum,
                OPUS_PAYLOAD_TYPE,
                sent * rtp_interval,
                ts,
            );
            seqnum += 1;
            sent += 1;
        };

        receive_opus(at(20));
        receive_opus(at(40));
        receive_opus(at(60));

        assert_eq!(
            Some(expected_bytes(ssrc, 0, 12, 0, 0)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(65))
        );

        // make it so only the middle 32 bits match the mask
        let ntp_ts = 0xFFFF_FFFF_FFF0_FFFF;
        let rtp_ts = 10000000;
        let mut sender_report = SenderReport {
            header: RtcpHeader {
                has_padding: false,
                count_or_format: 0,
                payload_type: RTCP_TYPE_SENDER_REPORT,
                length_in_words: 6,
            },
            sender_info: SenderInfo {
                ssrc,
                ntp_ts,
                rtp_ts,
                packet_count: 2,
                octet_count: 100,
            },
            report_blocks: vec![],
        };
        receiver_report_sender.remember_received_sender_report(sender_report.clone(), at(80));

        // 5 millis duration to nanos
        let delay = 5_000_000 / 15259;
        assert_eq!(
            Some(expected_bytes(ssrc, 0, 12, 0xFFFFFFF0, delay)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(85))
        );

        // earlier sender report is ignored
        sender_report.sender_info.ntp_ts = 0xFFFF_FFFF_FF00_FFFF;
        receiver_report_sender.remember_received_sender_report(sender_report.clone(), at(90));
        assert_eq!(
            Some(expected_bytes(ssrc, 0, 12, 0xFFFFFFF0, delay)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(85))
        );

        // newer reports are remembered
        sender_report.sender_info.ntp_ts = 0xFFFF_FFFF_FFFF_FFFF;
        receiver_report_sender.remember_received_sender_report(sender_report, at(125));

        let delay = 10_000_000 / 15259;
        assert_eq!(
            Some(expected_bytes(ssrc, 0, 12, 0xFFFFFFFF, delay)),
            receiver_report_sender.write_receiver_report_block(ssrc, at(135))
        );
    }

    #[test]
    fn test_delay_from_last_sr() {
        let now = Instant::now();
        let last_sr_time = now - Duration::from_secs(5);

        // check if close to expected value (within 150 microseconds)
        assert!((5 * 2_u32.pow(16)).abs_diff(calculate_dlsr(last_sr_time, now)) < 10);

        // within 15ms after 15mins.
        let last_sr_time = now - Duration::from_secs(60 * 15);
        assert!((60 * 15 * 2_u32.pow(16)).abs_diff(calculate_dlsr(last_sr_time, now)) < 1000);

        let too_old_to_matter = now - Duration::from_secs(2_u64.pow(16) + 1);
        assert_eq!(0, calculate_dlsr(too_old_to_matter, now));
    }

    #[test]
    fn test_sender_report_basic() {
        let mut report_sender = RtcpReportSender::new(Instant::now());

        let ssrc = 123456;
        // Given a 20 ms ptime (50 packets / second) and a sample rate of 48000, RTP timestamps
        // would increment by this amount assuming no other delays.
        let sample_rate = 48000;
        let packet_rate = 50;
        let rtp_interval = sample_rate / packet_rate;
        // rtp duration for 5 milliseconds
        let now = Instant::now();
        let at = |millis| now + Duration::from_millis(millis);
        let mut seqnum: FullSequenceNumber = 1;
        let mut sent = 0;
        let mut next_packet = |pt, packet_size| {
            let packet = EncryptedPacket::with_empty_tag(
                pt,
                seqnum,
                sent * rtp_interval,
                ssrc,
                None,
                None,
                &vec![1u8; packet_size],
            );
            seqnum += 1;
            sent += 1;
            packet
        };

        assert_eq!(
            None,
            report_sender.rtcp_report_payload_type(),
            "Nothing received or sent, should have no report"
        );
        assert_eq!(
            None,
            report_sender.write_report_block_in_place(ssrc, now, &mut vec![]),
            "Nothing received or sent, should have no report"
        );

        let mut buffer = vec![];
        report_sender.remember_sent(&next_packet(OPUS_PAYLOAD_TYPE, 5), at(20));
        assert_eq!(
            Some(RTCP_TYPE_SENDER_REPORT),
            report_sender.rtcp_report_payload_type()
        );
        report_sender.write_report_block_in_place(ssrc, at(25), &mut buffer);
        assert_eq!(
            SenderInfo {
                ssrc,
                ntp_ts: 0,
                rtp_ts: 0,
                packet_count: 1,
                octet_count: 5
            },
            SenderInfo::from_bytes(&buffer),
        );

        assert_eq!(
            None,
            report_sender.rtcp_report_payload_type(),
            "Report status cleared, should be none pending"
        );

        let mut buffer = vec![];
        report_sender.remember_sent(&next_packet(OPUS_PAYLOAD_TYPE, 100), at(40));
        report_sender.write_report_block_in_place(ssrc, at(45), &mut buffer);
        assert_eq!(
            SenderInfo {
                ssrc,
                ntp_ts: 0,
                rtp_ts: rtp_interval,
                packet_count: 2,
                octet_count: 105
            },
            SenderInfo::from_bytes(&buffer),
            "SenderReport correctly updates"
        );
        assert_eq!(
            None,
            report_sender.rtcp_report_payload_type(),
            "Report status cleared, should be none pending"
        );

        report_sender.remember_sent(&next_packet(CLIENT_SERVER_DATA_PAYLOAD_TYPE, 100), at(40));
        assert_eq!(
            None,
            report_sender.rtcp_report_payload_type(),
            "Should ignore data packets"
        );
        let mut rtx_packet = next_packet(OPUS_PAYLOAD_TYPE, 100);
        rtx_packet.set_seqnum_in_payload(123545);
        report_sender.remember_sent(&rtx_packet, at(40));
        assert_eq!(
            None,
            report_sender.rtcp_report_payload_type(),
            "Should ignore RTX packets"
        );
    }

    #[test]
    fn test_forwarded_sender_info_has_ntp_ts_zero() {
        let ssrc = 123456;
        let now = Instant::now();
        let at = |millis| now + Duration::from_millis(millis);
        let sent_rtp_ts = 960;
        let forwarded = SenderReport {
            header: RtcpHeader {
                has_padding: false,
                count_or_format: 0,
                payload_type: RTCP_TYPE_SENDER_REPORT,
                length_in_words: 6,
            },
            sender_info: SenderInfo {
                ssrc,
                ntp_ts: 0x1234_5678_9ABC_DEF0,
                rtp_ts: 10000000,
                packet_count: 2,
                octet_count: 100,
            },
            report_blocks: vec![],
        };
        let write_sender_info = |preserves_rtp_timestamps| {
            let mut report_sender = RtcpReportSender::new(now);
            report_sender.remember_sent(
                &EncryptedPacket::with_empty_tag(
                    OPUS_PAYLOAD_TYPE,
                    1,
                    sent_rtp_ts,
                    ssrc,
                    None,
                    None,
                    &[1u8; 5],
                ),
                at(10),
            );
            report_sender.remember_forwarded_sender_info(
                &forwarded,
                preserves_rtp_timestamps,
                at(20),
            );
            let mut buffer = vec![];
            report_sender.write_report_block_in_place(ssrc, at(30), &mut buffer);
            SenderInfo::from_bytes(&buffer)
        };

        let sender_info = write_sender_info(true);
        assert_eq!(
            (0, forwarded.sender_info.rtp_ts),
            (sender_info.ntp_ts, sender_info.rtp_ts),
            "NTP timestamp is zero when RTP timestamps are preserved"
        );

        let sender_info = write_sender_info(false);
        assert_eq!(
            (0, sent_rtp_ts),
            (sender_info.ntp_ts, sender_info.rtp_ts),
            "NTP timestamp is zero when RTP timestamps are not preserved"
        );
    }

    #[test]
    fn test_remember_report_blocks_filtering() {
        let ssrc = 123456;
        let now = Instant::now();
        let at = |millis| now + Duration::from_millis(millis);
        // Receivers echo back an LSR of zero since our SenderReports have an NTP timestamp of zero
        let block = |highest_sequence_num, fraction_loss, dlsr_millis: u32| ReportBlock {
            ssrc,
            fraction_loss,
            cumulative_loss_count: U24::try_from(0u32).unwrap(),
            highest_sequence_num,
            jitter: 0,
            last_sender_report: 0,
            delay_last_sender_report: dlsr_millis * 65536 / 1000,
        };
        let last_frac = |report_sender: &RtcpReportSender| {
            report_sender
                .received_report_stats
                .last_receiver_report_block
                .as_ref()
                .map(|block| block.fraction_loss)
        };
        let rtt_millis = |report_sender: &RtcpReportSender| -> Option<(f64, Instant)> {
            report_sender
                .rtt_estimate()
                .map(|(rtt, updated)| (rtt.as_secs_f64() * 1000.0, updated))
        };

        let mut report_sender = RtcpReportSender::new(now);
        report_sender.remember_sent(
            &EncryptedPacket::with_empty_tag(
                OPUS_PAYLOAD_TYPE,
                1,
                960,
                ssrc,
                None,
                None,
                &[1u8; 5],
            ),
            at(0),
        );

        // Before the receiver has a SenderReport, the report block is still used for loss
        report_sender.remember_report_block(block(10, 5, 0), at(500));
        assert_eq!(Some(5), last_frac(&report_sender));
        assert_eq!(None, rtt_millis(&report_sender));

        report_sender.write_report_block_in_place(ssrc, at(1000), &mut vec![]);

        // Receiver held our SenderReport for 40ms, so the RTT is 60ms
        report_sender.remember_report_block(block(20, 7, 40), at(1100));
        assert_eq!(Some(7), last_frac(&report_sender));
        let (rtt, rtt_last_updated_ts) = rtt_millis(&report_sender).unwrap();
        assert!((rtt - 60.0).abs() < 1.0, "unexpected rtt {rtt}");
        assert_eq!(at(1100), rtt_last_updated_ts);

        // A reordered, older report block is ignored
        report_sender.remember_report_block(block(15, 99, 50), at(1150));
        assert_eq!(Some(7), last_frac(&report_sender));

        // A report block about an earlier SenderReport is used for loss but not RTT
        report_sender.remember_report_block(block(25, 9, 500), at(1200));
        assert_eq!(Some(9), last_frac(&report_sender));
        assert_eq!(rtt_last_updated_ts, rtt_millis(&report_sender).unwrap().1);

        // A report block without DLSR is used for loss but not RTT
        report_sender.remember_report_block(block(30, 11, 0), at(1300));
        assert_eq!(Some(11), last_frac(&report_sender));
        assert_eq!(rtt_last_updated_ts, rtt_millis(&report_sender).unwrap().1);

        // A large drop in the highest seqnum is a stream restart, not an old report block
        let frac_loss = 15;
        report_sender.remember_report_block(block(2000, frac_loss - 1, 0), at(1400));
        report_sender.remember_report_block(block(10, frac_loss, 0), at(1500));
        assert_eq!(Some(frac_loss), last_frac(&report_sender));
    }

    #[test]
    fn test_serialize_and_encrypt_payload_alignment() {
        let (_, encrypt) = new_srtp_keys(0);
        let key = &encrypt.rtcp.key;
        let salt = &encrypt.rtcp.salt;
        let data = [0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        for (len, words) in [(0, 1u8), (1, 2), (2, 2), (3, 2), (4, 2), (5, 3)] {
            let payload = &data[..len];
            let index = len as u32;
            let packet = ControlPacket::serialize_and_encrypt(
                206, 1, false, 0x01020304, payload, index, key, salt,
            )
            .unwrap();

            let mut expected = vec![0x81, 206, 0, words, 1, 2, 3, 4];
            expected.extend_from_slice(payload);
            expected.resize(
                (usize::from(words) + 1) * 4 + SRTP_AUTH_TAG_LEN + SRTCP_FOOTER_LEN,
                0,
            );
            assert_eq!(
                packet,
                ControlPacket::encrypt(expected, 0x01020304, index, key, salt).unwrap(),
                "payload length {len}"
            );
        }
    }

    #[test]
    fn test_encrypt() {
        let (_, encrypt) = new_srtp_keys(0);
        let report = SenderReport {
            header: RtcpHeader {
                length_in_words: 6,
                has_padding: false,
                count_or_format: 0,
                payload_type: 200,
            },
            sender_info: SenderInfo {
                ssrc: 100,
                ntp_ts: 8888888,
                rtp_ts: 8888888,
                packet_count: 32,
                octet_count: 64,
            },
            report_blocks: vec![],
        };
        let mut packet = report.to_vec();
        packet.extend_from_slice(&[0u8; 20]);

        let mut encrypted =
            ControlPacket::encrypt(packet, 100, 1, &encrypt.rtcp.key, &encrypt.rtcp.salt).unwrap();
        let decrypted = ControlPacket::parse_and_decrypt_in_place(
            &mut encrypted,
            &encrypt.rtcp.key,
            &encrypt.rtcp.salt,
        )
        .unwrap();
        assert_eq!(decrypted.sender_reports[0], report)
    }
}

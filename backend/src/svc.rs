//
// Copyright 2026 Signal Messenger, LLC
// SPDX-License-Identifier: AGPL-3.0-only
//

pub mod allocator;
mod frame_tracker;
mod simple_bitset;

use std::{
    fmt::Debug,
    ops::{Deref, DerefMut},
    sync::LazyLock,
};

use calling_common::{
    CheckedDataRateTracker, DataRate, DataRateTracker, DemuxId, Duration, Instant, VideoHeight,
};
use log::{debug, trace, warn};
use metrics::event;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use thiserror::Error;

use crate::{
    call::RtpToSend,
    rtp::{
        self, ActiveDecodeTargetsBitmask, DependencyDescriptor, Dti, ExtendedDescriptorFields,
        FrameDependencyDefinition, FullFrameNumber, FullSequenceNumber, MandatoryDescriptorFields,
        Resolution, RtpStreamAllocation, TemplateDependencyStructure, TruncatedFrameNumber,
        expand_frame_number, packet_buffer::PacketBuffer,
    },
    svc::{
        ScalableVideoError::{
            ActiveDecodeTargetsBitmaskNotAvailable, DependencyDescriptorNotAvailable,
            DependencyStructureNotAvailable, FailedToCreatePacket, IncomingVideoLimitExceeded,
            InconsistentState, InvalidDemuxId, InvalidTemplateId,
        },
        frame_tracker::{FrameTracker, PacketInfo},
    },
};

/// Maximum number of expected clients. For best performance, this constant should reflect
/// the maximum number of expected clients. Heap allocations will be performed If the number
/// of clients exceeds this value.
pub const MAX_EXPECTED_CLIENTS: usize = 75;
/// Periodic report generation period
const PERIODIC_REPORT_GENERATION_PERIOD: Duration = Duration::from_secs(10);
/// How much bitrate to assume clients will use to send layer 0 video.
const ASSUMED_BASE_LAYER_RATE: DataRate = DataRate::from_kbps(150);
/// Maximum inbound video data rate per SSRC
const MAX_VIDEO_DATA_RATE_PER_SSRC: DataRate = DataRate::from_kbps(30000);
/// Maximum number of packets to buffer
const PACKET_BUFFER_SIZE: usize = 5;

/// A VLA rate change of at most this percentage of the old rate is not "significant" -- see
/// `ScalableVideoSender::vla_differs_significantly`.
///
/// Every significant VLA change rebuilds the decode targets, suppresses forwarding for all
/// receivers and reallocates the whole call. RingRTC sends rate-only VLA changes on keyframes
/// only, and the rates almost never match exactly, so without a threshold every keyframe would
/// reallocate.
///
/// This threshold is above the noise, and below the smallest gap between decode targets.
const VLA_RATE_CHANGE_THRESHOLD_PCT: u64 = 9;
/// A sender that sends no video for this long is treated as paused. While paused, the sender
/// offers no decode targets to the allocator and no key frames are requested from it.
const SENDER_PAUSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The largest frame number jump a receiver sees between frames forwarded to it. A larger gap
/// is shrunk to exactly this by shifting the outgoing frame numbers -- see
/// `ScalableVideoReceiver::rewrite_packet`.
///
/// It must stay above the largest distance a frame can reference (4096 frames), so references
/// into a gap remain missing on the receiver instead of landing on frames sent before the
/// gap.
///
/// It must stay below half the 16-bit frame number space, where the receiver would unwrap the frame
/// number backwards and drop everything until it caught up.
const MAX_FRAME_NUMBER_JUMP: FullFrameNumber = 0x7000;
const _: () = assert!(4096 < MAX_FRAME_NUMBER_JUMP && MAX_FRAME_NUMBER_JUMP <= 0x8000 - 4096);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScalableVideoError {
    #[error("Dependency structure not available")]
    DependencyStructureNotAvailable,
    #[error("Dependency descriptor not available")]
    DependencyDescriptorNotAvailable,
    #[error("Failed to create packet")]
    FailedToCreatePacket,
    #[error("Invalid demux ID {0:?}")]
    InvalidDemuxId(DemuxId),
    #[error("Inconsistent state")]
    InconsistentState,
    #[error("Invalid template ID")]
    InvalidTemplateId,
    #[error("Active decode targets bitmask is not available")]
    ActiveDecodeTargetsBitmaskNotAvailable,
    #[error("Frame tracker error")]
    FrameTrackerError(#[from] frame_tracker::FrameTrackerError),
    #[error("Incoming video limit exceeded")]
    IncomingVideoLimitExceeded,
}

#[derive(Default, Debug)]
struct Stats {
    n_recv: usize,
    n_sent: usize,
    n_chain_broken: usize,
    n_decode_target_switch: usize,
}

pub struct ScalableVideoState {
    demux_id: DemuxId,
    sender: ScalableVideoSender,
    receivers: Receivers,
    next_periodic_report_time: Instant,
    packet_buffer: PacketBuffer,
}

#[derive(Default)]
struct Receivers(FxHashMap<DemuxId, ScalableVideoReceiver>);

/// Represents a scalable video receiver.
struct ScalableVideoReceiver {
    // The receiver's demux ID.
    demux_id: DemuxId,
    seqnum_offset: FullSequenceNumber,
    // The decode target to which the receiver is about to switch
    switch_decode_target: Option<DecodeTarget>,
    // The decode target bitmask to which the receiver is about to switch.
    switch_decode_target_bitmask: ActiveDecodeTargetsBitmask,
    // The active decode target
    active_decode_target: Option<DecodeTarget>,
    // The active deocode target bitmask
    active_decode_target_bitmask: ActiveDecodeTargetsBitmask,
    // Current frame number
    current_frame_number: Option<FullFrameNumber>,
    // Subtracted from incoming frame numbers so that the receiver never sees a frame number
    // jump larger than `MAX_FRAME_NUMBER_JUMP`.
    frame_offset: FullFrameNumber,
    // Incoming frame number of the last packet sent to the receiver. `None` until the first
    // packet is sent.
    last_sent_frame_number: Option<FullFrameNumber>,
    // Current rate.
    send_rate: DataRateTracker,
    // Current send/receive stats.
    stats: Stats,
}

/// Represents a scalable video sender, providing functionality
/// to handle and track dependencies, allocation, and decode target
/// information.
///
/// The `ScalableVideoSender` struct is primarily designed to manage the
/// structure of scalable video streams, ensuring proper handling of
/// dependencies, tracking frames, and maintaining allocation details for
/// RTP streams.
#[derive(Debug, Default)]
struct ScalableVideoSender {
    // An optional `TemplateDependencyStructure`, which defines the dependency
    // relationships between the layers of the scalable video stream.
    dependency_structure: Option<TemplateDependencyStructure>,
    max_inbound_seqnum: Option<FullSequenceNumber>,
    // Currently active decode targets.
    active_decode_targets_bitmask: ActiveDecodeTargetsBitmask,
    // Allocation details for the RTP video layers.
    video_layer_allocation: RtpStreamAllocation,
    // Frame tracker for this sender. Keeps track of which frames have been
    // fully received and which frames are currently in flight.
    frame_tracker: FrameTracker,
    max_frame_number: FullFrameNumber,
    // List of `DecodeTargetInfo` structures containing information about each
    // available target in the scalable video stream. This information is
    // updated whenever a new template dependency structure is received.
    decode_targets: DecodeTargetInfoList,
    // Will be set to true if a PLI needs to be sent to the sender.
    needs_keyframe: bool,
    // The rate tracker that is used to limit inbound video processing. All packets received
    // from the sender will be dropped while the inbound data rate is found to be excessive.
    rate_tracker: ScalableVideoDataRateTracker,
    // When the most recent packet was received from the sender.
    last_packet_time: Option<Instant>,
    // Whether the sender is sending video. See SENDER_PAUSE_TIMEOUT.
    activity: SenderActivity,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum SenderActivity {
    #[default]
    Active,
    Paused,
    Resumed,
}

/// SVC-specific Data rate tracker used to ensure that incoming SVC video is kept in check.
/// This is a simple wrapper around [`CheckedDataRateTracker`] that provides a [`Default`]
/// implementation.
#[derive(Debug)]
struct ScalableVideoDataRateTracker(CheckedDataRateTracker);

impl Default for ScalableVideoDataRateTracker {
    fn default() -> Self {
        Self(CheckedDataRateTracker::new(
            Some(ASSUMED_BASE_LAYER_RATE),
            MAX_VIDEO_DATA_RATE_PER_SSRC,
        ))
    }
}

impl Deref for ScalableVideoDataRateTracker {
    type Target = CheckedDataRateTracker;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ScalableVideoDataRateTracker {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[derive(Debug)]
pub struct ExtendedPacketInfo {
    pub full_frame_number: FullFrameNumber,
    pub needs_allocation: bool,
    pub sender_resumed: bool,
    pub frame_dependency_definition: FrameDependencyDefinition,
    pub end_of_frame: bool,
    pub is_new_max_seqnum: bool,
}

/// The `DecodeTargetInfo` struct holds metadata about a target's decoding parameters,
/// including its data rate, resolution, and associated chain index.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DecodeTargetInfo {
    /// Target's data rate, as reported by the sender.
    pub rate: DataRate,
    /// Target's resolution.
    pub resolution: Resolution,
    /// Index of the chain protecting the target.
    pub chain_index: usize,
}

pub type DecodeTargetInfoLists<'a> = SmallVec<[&'a DecodeTargetInfoList; 16]>;

type DecodeTarget = usize;

#[derive(Debug, Default, PartialEq)]
pub struct DecodeTargetInfoList(SmallVec<[DecodeTargetInfo; 16]>);

impl From<SmallVec<[DecodeTargetInfo; 16]>> for DecodeTargetInfoList {
    fn from(slice: SmallVec<[DecodeTargetInfo; 16]>) -> Self {
        DecodeTargetInfoList(slice)
    }
}

impl Deref for DecodeTargetInfoList {
    type Target = SmallVec<[DecodeTargetInfo; 16]>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for DecodeTargetInfoList {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl DecodeTargetInfoList {
    pub fn empty() -> &'static Self {
        static EMPTY_DECODE_TARGET_LIST: LazyLock<DecodeTargetInfoList> =
            LazyLock::new(DecodeTargetInfoList::default);

        &EMPTY_DECODE_TARGET_LIST
    }
}

impl Stats {
    fn inc(counter: &mut usize) {
        *counter = counter.saturating_add(1);
    }

    fn inc_recv(&mut self) {
        Self::inc(&mut self.n_recv);
    }

    fn inc_sent(&mut self) {
        Self::inc(&mut self.n_sent);
    }

    fn inc_chain_broken(&mut self) {
        Self::inc(&mut self.n_chain_broken);
    }

    fn inc_decode_target_switch(&mut self) {
        Self::inc(&mut self.n_decode_target_switch);
    }
}

impl Receivers {
    fn get(&self, demux_id: DemuxId) -> Option<&ScalableVideoReceiver> {
        self.0.get(&demux_id)
    }

    fn get_mut(&mut self, demux_id: DemuxId) -> Option<&mut ScalableVideoReceiver> {
        self.0.get_mut(&demux_id)
    }

    fn remove(&mut self, demux_id: DemuxId) {
        self.0.remove(&demux_id);
    }

    fn insert(&mut self, demux_id: DemuxId, receiver: ScalableVideoReceiver) {
        self.0.insert(demux_id, receiver);
    }

    fn tick(&mut self, now: Instant) {
        for receiver in self.0.values_mut() {
            receiver.tick(now);
        }
    }

    fn suppress_forwarding(&mut self) {
        for receiver in self.0.values_mut() {
            receiver.suppress_forwarding();
        }
    }

    fn log_periodic_report(&self, sender: &ScalableVideoSender) {
        for receiver in self.0.values() {
            receiver.log_periodic_report(sender);
        }
    }

    fn dispatch_packet(
        &mut self,
        inbound_rtp: &rtp::Packet<&[u8]>,
        ext_info: ExtendedPacketInfo,
        sender: &ScalableVideoSender,
        now: Instant,
    ) -> (Vec<RtpToSend>, bool) {
        let mut rtp_to_send = Vec::with_capacity(self.0.len());
        let mut needs_keyframe = false;
        for receiver in self.0.values_mut() {
            match receiver.dispatch_packet(inbound_rtp, &ext_info, sender, now, &mut rtp_to_send) {
                Ok(keyframe_requested) => needs_keyframe |= keyframe_requested,
                Err(e) => {
                    warn!(
                        "svc: {:?}: failed to dispatch packet: {e}",
                        receiver.demux_id
                    );
                    receiver.on_dropped_packet(&ext_info);
                    receiver.suppress_forwarding();
                }
            }
        }
        (rtp_to_send, needs_keyframe)
    }
}

#[cfg(test)]
impl Default for ScalableVideoState {
    fn default() -> Self {
        Self {
            demux_id: DemuxId::from_const(0),
            sender: ScalableVideoSender::default(),
            receivers: Receivers::default(),
            next_periodic_report_time: Instant::now(),
            packet_buffer: PacketBuffer::new(PACKET_BUFFER_SIZE),
        }
    }
}

impl ScalableVideoState {
    pub fn get_template_dependency_structure(&self) -> Option<TemplateDependencyStructure> {
        self.sender.dependency_structure.clone()
    }

    pub fn new(demux_id: DemuxId, now: Instant) -> Self {
        event!("calling.svc.client");
        Self {
            demux_id,
            sender: Default::default(),
            receivers: Default::default(),
            next_periodic_report_time: now + PERIODIC_REPORT_GENERATION_PERIOD,
            packet_buffer: PacketBuffer::new(PACKET_BUFFER_SIZE),
        }
    }

    /// Enqueues a packet in the internal packet buffer. If this method yields a packet, that
    /// packet should be submitted to [`ScalableVideoState::handle_packet`].
    pub fn enqueue_packet(&mut self, packet: &rtp::Packet<&[u8]>) -> Option<rtp::Packet<Vec<u8>>> {
        self.packet_buffer.push_packet_and_yield(packet)
    }

    pub fn update_incoming_rate(
        &mut self,
        incoming_rtp: &rtp::Packet<&[u8]>,
        now: Instant,
    ) -> Result<(), ScalableVideoError> {
        self.sender.update_rate_tracker(incoming_rtp, now)
    }

    pub fn needs_keyframe(&self) -> bool {
        // A paused sender has no frames to encode. The request goes out once it resumes.
        self.sender.needs_keyframe && self.sender.activity != SenderActivity::Paused
    }

    pub fn add_receiver(&mut self, receiver_demux_id: DemuxId, now: Instant) {
        trace!(
            "svc: {:?}: new receiver: {receiver_demux_id:?}",
            self.demux_id
        );
        self.sender.needs_keyframe = true;
        let init_seqnum_offset = self
            .sender
            .max_inbound_seqnum
            .unwrap_or(0)
            .saturating_sub(PACKET_BUFFER_SIZE as u64);
        self.receivers.insert(
            receiver_demux_id,
            ScalableVideoReceiver::new(receiver_demux_id, init_seqnum_offset, now),
        );
    }

    pub fn remove_receiver(&mut self, receiver_demux_id: DemuxId) {
        self.receivers.remove(receiver_demux_id);
    }

    /// Returns the maximum video height currently sent by the sender.
    pub fn get_maximum_video_height(&self) -> Option<VideoHeight> {
        self.sender.get_maximum_video_height()
    }

    /// Initiates a PLI send to the sender.
    pub fn set_needs_keyframe(&mut self) {
        self.sender.needs_keyframe = true;
    }

    /// Returns the list of active decode targets. This list will not include those
    /// targets for which we did not get VLA information. This returned list is empty
    /// while the sender is paused.
    pub fn get_decode_targets(&self) -> &DecodeTargetInfoList {
        if self.sender.activity == SenderActivity::Paused {
            DecodeTargetInfoList::empty()
        } else {
            &self.sender.decode_targets
        }
    }

    /// Retrieves the currently active decode target for the given receiver.
    pub fn get_decode_target_for_receiver(
        &self,
        receiver_demux_id: DemuxId,
    ) -> Option<DecodeTarget> {
        self.receivers
            .get(receiver_demux_id)
            .and_then(|receiver| receiver.active_decode_target)
    }

    /// Sets or clears the decode target for the given receiver.
    /// Passing `None` for `decode_target` effectively shuts down forwarding
    /// for the given client.
    pub fn set_decode_target_for_receiver(
        &mut self,
        receiver_demux_id: DemuxId,
        decode_target: Option<DecodeTarget>,
    ) -> Result<(), ScalableVideoError> {
        let decode_target_params = if let Some(decode_target) = decode_target {
            match self.sender.active_decode_targets_bitmask.size() {
                Some(size)
                    if size > decode_target && self.sender.decode_targets.len() > decode_target =>
                {
                    Some((decode_target, size))
                }
                Some(_) => {
                    warn!("svc: {receiver_demux_id:?} bad decode target: {decode_target}");
                    return Err(InconsistentState);
                }
                None => {
                    warn!("svc: {receiver_demux_id:?} no decode targets");
                    return Err(ActiveDecodeTargetsBitmaskNotAvailable);
                }
            }
        } else {
            None
        };
        self.receivers
            .get_mut(receiver_demux_id)
            .ok_or(InvalidDemuxId(receiver_demux_id))?
            .request_decode_target_switch(decode_target_params);
        Ok(())
    }

    /// Performs initial packet handling. If the packet contains *updated* dependency
    /// information, the internal structures are updated. Only those packets that have
    /// been yielded by [`ScalableVideoState::enqueue_packet`] should be submitted to
    /// this method.
    pub fn handle_packet(
        &mut self,
        inbound_rtp: &rtp::Packet<&[u8]>,
        now: Instant,
    ) -> Result<ExtendedPacketInfo, ScalableVideoError> {
        let size = inbound_rtp.size();
        event!("calling.svc.inbound.bytes", size.as_bytes() as usize);
        match self.sender.handle_packet(inbound_rtp, now) {
            Ok(ext_info) => {
                // Allocation is required if the underlying dependency structure has been
                // updated. Reset decode targets for all receivers since they could/are
                // invalid at this point.
                if ext_info.needs_allocation {
                    self.receivers.suppress_forwarding();
                }
                Ok(ext_info)
            }
            Err(e) => match e {
                DependencyDescriptorNotAvailable => {
                    self.sender.needs_keyframe = true;
                    event!("calling.video.no_descriptor");
                    Err(DependencyDescriptorNotAvailable)
                }
                DependencyStructureNotAvailable => {
                    event!("calling.svc.inbound.no_dependency_structure");
                    Err(DependencyStructureNotAvailable)
                }
                InvalidTemplateId => {
                    self.sender.needs_keyframe = true;
                    event!("calling.svc.inbound.invalid_template");
                    Err(InvalidTemplateId)
                }
                e => {
                    trace!("svc: error: {e}");
                    Err(e)
                }
            },
        }
    }

    pub fn dispatch_packet(
        &mut self,
        inbound_rtp: &rtp::Packet<&[u8]>,
        ext_info: ExtendedPacketInfo,
        now: Instant,
    ) -> Vec<RtpToSend> {
        let (rtp_to_send, needs_keyframe) =
            self.receivers
                .dispatch_packet(inbound_rtp, ext_info, &self.sender, now);
        if needs_keyframe {
            self.sender.needs_keyframe = true;
        }
        rtp_to_send
    }

    /// Advances time-dependent state for all receivers and the sender, emits a periodic
    /// debug-level report if due, and recomputes the target send rate.
    pub fn tick(&mut self, now: Instant) {
        self.receivers.tick(now);
        self.sender.tick(now);
        self.log_periodic_report(now);
    }

    fn log_periodic_report(&mut self, now: Instant) {
        if now >= self.next_periodic_report_time {
            self.next_periodic_report_time = now + PERIODIC_REPORT_GENERATION_PERIOD;
            if log::log_enabled!(log::Level::Debug) {
                self.receivers.log_periodic_report(&self.sender);
            }
        }
    }
}

impl ScalableVideoReceiver {
    fn new(demux_id: DemuxId, initial_seqnum_offset: FullSequenceNumber, _now: Instant) -> Self {
        Self {
            demux_id,
            seqnum_offset: initial_seqnum_offset,
            current_frame_number: None,
            frame_offset: 0,
            last_sent_frame_number: None,
            switch_decode_target: None,
            switch_decode_target_bitmask: ActiveDecodeTargetsBitmask::Uninitialized,
            active_decode_target: None,
            active_decode_target_bitmask: ActiveDecodeTargetsBitmask::Uninitialized,
            send_rate: DataRateTracker::default(),
            stats: Stats::default(),
        }
    }

    /// Must be invoked for every dropped packet. Updates stats and adjusts the seqnum
    /// generation logic to take into account the dropped packet.
    #[inline]
    fn on_dropped_packet(&mut self, ext_info: &ExtendedPacketInfo) {
        if ext_info.is_new_max_seqnum {
            self.seqnum_offset += 1;
        }
    }

    #[inline]
    fn on_sent(&mut self, outbound_rtp: &rtp::Packet<Vec<u8>>, now: Instant) {
        self.stats.inc_sent();
        let size = outbound_rtp.size();
        self.send_rate.push(size, now);
        event!("calling.svc.outbound.bytes", size.as_bytes() as usize);
    }

    #[inline]
    fn bump_seqnum(&mut self, inbound_seqnum: FullSequenceNumber) -> FullSequenceNumber {
        inbound_seqnum.saturating_sub(self.seqnum_offset)
    }

    #[inline]
    fn switch_decode_target(&mut self) {
        debug_assert!(
            self.switch_decode_target.is_some()
                && self.switch_decode_target_bitmask != ActiveDecodeTargetsBitmask::Uninitialized
        );
        if self.active_decode_target != self.switch_decode_target {
            self.active_decode_target = self.switch_decode_target;
            self.active_decode_target_bitmask = self.switch_decode_target_bitmask;
            self.switch_decode_target = None;
            self.switch_decode_target_bitmask = ActiveDecodeTargetsBitmask::Uninitialized;
            self.stats.inc_decode_target_switch();
            trace!(
                "svc: {:?}: decode target switch: {:?}",
                self.demux_id, self.active_decode_target,
            );
        }
    }

    /// Attempts to downgrade the currently selected active decode target by checking
    /// the chains of the available lower decode targets, looking for the best one with
    /// its chain intact. Once an appropriate decode target is found, the switch is
    /// immediately made. Otherwise, forwarding to the receiver is suppressed.
    ///
    /// Returns `true` if forwarding was suppressed, in which case nothing can be forwarded to
    /// the receiver until the next keyframe.
    fn on_chain_broken(
        &mut self,
        sender: &ScalableVideoSender,
        frame_dep: &FrameDependencyDefinition,
    ) -> Result<bool, ScalableVideoError> {
        self.stats.inc_chain_broken();
        let (Some(active_decode_target), Some(current_frame_number)) =
            (self.active_decode_target, self.current_frame_number)
        else {
            return Ok(false);
        };
        let (Some(bitmask), Some(size)) = (
            sender.active_decode_targets_bitmask.bitmask(),
            sender.active_decode_targets_bitmask.size(),
        ) else {
            self.suppress_forwarding();
            return Ok(true);
        };

        let mut selected_target = None;
        for target in (0..=active_decode_target).rev() {
            if bitmask & (1 << target) != 0
                && sender.is_chain_intact(target, current_frame_number, frame_dep)?
            {
                selected_target = Some((target, size));
                break;
            }
        }

        if selected_target.is_some() {
            self.request_decode_target_switch(selected_target);
            self.switch_decode_target();
            Ok(false)
        } else {
            self.suppress_forwarding();
            Ok(true)
        }
    }

    /// Removes the currently selecte active decode target and clears the pending decode
    /// target switch request.
    fn suppress_forwarding(&mut self) {
        trace!("svc: {:?}: suppressing forwarding", self.demux_id);
        self.active_decode_target = None;
        self.active_decode_target_bitmask = ActiveDecodeTargetsBitmask::Uninitialized;
        self.switch_decode_target = None;
        self.switch_decode_target_bitmask = ActiveDecodeTargetsBitmask::Uninitialized;
    }

    /// Requests a decode target switch. The actual switch will be performed at a later point,
    /// when the next packet is processed. Passing `None` for the decode target will result
    /// in immediate suppression of forwarding.
    fn request_decode_target_switch(&mut self, decode_target: Option<(DecodeTarget, usize)>) {
        if let Some((target, size)) = decode_target {
            // If the request is to set the same decode target as the target that is currently
            // selected, we'll simply clear the current switch request, if there is one. It is
            // simply being overridden by something that is, effectively, a no-op.
            if self.active_decode_target == Some(target) {
                self.switch_decode_target = None;
                self.switch_decode_target_bitmask = ActiveDecodeTargetsBitmask::Uninitialized;
            } else if self.switch_decode_target != Some(target) {
                let v = 1 << target;
                let bitmask = ActiveDecodeTargetsBitmask::Available {
                    bitmask: v | (v - 1),
                    size,
                };
                self.switch_decode_target = Some(target);
                self.switch_decode_target_bitmask = bitmask;
            }
        } else {
            self.suppress_forwarding();
        }
    }

    fn tick(&mut self, now: Instant) {
        self.send_rate.update(now);
    }

    /// Evaluates whether decode target switch can be performed. It is always invoked on the frame
    /// boundary. Returns `Some(result)` if it was able to conclusively determine that a switch can
    /// be performed. If `None` is returned it indicates that the switch is a temporal-only switch,
    /// and that the frame dependency structure needs to be consulted.
    ///
    /// This is primarily optimized to handle LxTy_KEY and SxTy layering schemes due to their
    /// dependence on keyframes.
    fn evaluate_switching_point(
        active_target: Option<DecodeTarget>,
        switch_target: DecodeTarget,
        dependency_structure: &TemplateDependencyStructure,
        inbound_rtp: &rtp::Packet<&[u8]>,
    ) -> Result<Option<bool>, ScalableVideoError> {
        let is_keyframe = inbound_rtp
            .dependency_descriptor
            .as_ref()
            .map(|(descriptor, _)| descriptor.is_key_frame())
            .unwrap_or(false);
        // If we don't currently have an active decode target, but this is a keyframe,
        // we can switch.
        let Some(active_target) = active_target else {
            return Ok(Some(is_keyframe));
        };
        let active_layer = dependency_structure
            .decode_target_layers
            .get(active_target)
            .ok_or(InconsistentState)?;
        let switch_layer = dependency_structure
            .decode_target_layers
            .get(switch_target)
            .ok_or(InconsistentState)?;
        // If there is no spatial switch we return None to indicate that the frame
        // dependency structure should be consulted for a temporal layer switch.
        if active_layer.spatial_id == switch_layer.spatial_id {
            Ok(None)
        } else {
            // Otherwise, we are doing a spatial switch and we should only switch if
            // this is a keyframe. This should be avoided if the mode is not one of
            // the SxTy or LxTy_KEY modes.
            Ok(Some(is_keyframe))
        }
    }

    /// This method manages packet forwarding for the receiver. If there is a pending request to
    /// switch the decode target, it will be evaluated here, prior to the evaluation of the packet.
    /// Finally, if the packet is determined that it can be forwarded, it will be added to
    /// the `rtp_to_send` list.
    ///
    /// This method returns `true` if this receiver requires a keyframe from the sender. This will
    /// happen if a pending decode target switch is waiting for a keyframe, or if a broken chain
    /// forced forwarding to be suppressed.
    fn dispatch_packet(
        &mut self,
        inbound_rtp: &rtp::Packet<&[u8]>,
        ext_info: &ExtendedPacketInfo,
        sender: &ScalableVideoSender,
        now: Instant,
        rtp_to_send: &mut Vec<RtpToSend>,
    ) -> Result<bool, ScalableVideoError> {
        let ExtendedPacketInfo {
            frame_dependency_definition: frame_dep,
            full_frame_number: frame_number,
            end_of_frame,
            ..
        } = ext_info;

        self.stats.inc_recv();

        // If this is a packet that belongs to one of the previous frames we'll reject it
        // (since we're not buffering packet (yet?)).
        if self.current_frame_number.is_some_and(|v| v > *frame_number) {
            self.on_dropped_packet(ext_info);
            return Ok(false);
        }

        let mut needs_keyframe = false;

        if self.current_frame_number.is_none_or(|v| v != *frame_number) {
            self.current_frame_number = Some(*frame_number);
            // If there is a switch pending, and we're at a switch point we'll perform a switch
            // here since we're starting a new frame. Otherwise, if there is a switch pending,
            // but this frame is not a good switching point, we'll resume processing frames with
            // the currently selected decode target until the switching point comes around.
            if let Some(switch_target) = self.switch_decode_target {
                let switch_eval_decision = Self::evaluate_switching_point(
                    self.active_decode_target,
                    switch_target,
                    frame_dep.template_dependency_structure(),
                    inbound_rtp,
                )?;
                let can_switch = match switch_eval_decision {
                    Some(can_switch) => {
                        // If we cannot switch because we're waiting for a keyframe we'll request
                        // one here in order to avoid a possible decoder stall.
                        needs_keyframe = !can_switch;
                        can_switch
                    }
                    None => {
                        let dti = frame_dep
                            .dti(switch_target)
                            .map_err(|_| InconsistentState)?;
                        dti == Dti::Switch
                    }
                };
                if can_switch {
                    self.switch_decode_target();
                    if !sender.is_chain_intact(switch_target, *frame_number, frame_dep)? {
                        needs_keyframe |= self.on_chain_broken(sender, frame_dep)?;
                    }
                }
            }
        }

        // No active decode target. Either a switch is pending and the check above has already
        // asked for a keyframe if one is needed, or the allocator chose not to forward to this
        // receiver, in which case a keyframe would be wasted.
        let Some(decode_target) = self.active_decode_target else {
            self.on_dropped_packet(ext_info);
            return Ok(needs_keyframe);
        };

        let dti = frame_dep
            .dti(decode_target)
            .map_err(|_| InconsistentState)?;
        if dti != Dti::NotPresent {
            let outbound_rtp = self.rewrite_packet(inbound_rtp, *frame_number, *end_of_frame)?;
            self.on_sent(&outbound_rtp, now);
            rtp_to_send.push((self.demux_id, outbound_rtp));
        } else {
            self.on_dropped_packet(ext_info);
        }

        Ok(needs_keyframe)
    }

    /// Creates a copy of the given packet that includes the active decode target bitmask.
    /// If the packet already contains the dependency descriptor with the extended fields,
    /// the decode target bitmask will be updated with the current value. Otherwise, a new
    /// decode target bitmask field will be added. The `frame_number` parameter is
    /// expected to be the frame number of the incoming packet. It may be rewritten if
    /// a large frame number gap is detected.
    fn rewrite_packet(
        &mut self,
        inbound_rtp: &rtp::Packet<&[u8]>,
        frame_number: FullFrameNumber,
        marker: bool,
    ) -> Result<rtp::Packet<Vec<u8>>, ScalableVideoError> {
        let (mut descriptor, _) = inbound_rtp
            .dependency_descriptor
            .as_ref()
            .ok_or(DependencyDescriptorNotAvailable)?
            .clone();

        let mut frame_offset = self.frame_offset;
        // Shrink any gap larger than MAX_FRAME_NUMBER_JUMP since the last frame sent, so
        // that the receiver doesn't unwrap the frame number backwards. The receiver still
        // sees a jump of MAX_FRAME_NUMBER_JUMP, so references into the gap stay missing.
        //
        // dispatch_packet drops packets of older frames, so frame_number can't be behind
        // the last frame sent. If that ever changes, a packet from before a closed gap would
        // need the offset in effect when its frame was sent, which isn't tracked.
        if let Some(last_sent_frame_number) = self.last_sent_frame_number {
            let delta = frame_number
                .checked_sub(last_sent_frame_number)
                .ok_or(InconsistentState)?;
            frame_offset += delta.saturating_sub(MAX_FRAME_NUMBER_JUMP);
        }

        descriptor.mandatory_fields.frame_number =
            (frame_number - frame_offset) as TruncatedFrameNumber;

        if let Some(ext_fields) = descriptor.extended_fields.as_mut() {
            ext_fields.active_decode_targets_bitmask = self.active_decode_target_bitmask;
        } else {
            descriptor.extended_fields = Some(ExtendedDescriptorFields {
                active_decode_targets_bitmask: self.active_decode_target_bitmask,
                ..Default::default()
            });
        }
        let seqnum = self.bump_seqnum(inbound_rtp.seqnum());
        let packet = inbound_rtp
            .rewrite_with_dependency_descriptor(seqnum, marker, &descriptor)
            .ok_or(FailedToCreatePacket)?;

        self.frame_offset = frame_offset;
        self.last_sent_frame_number = Some(frame_number);

        Ok(packet)
    }

    fn log_periodic_report(&self, sender: &ScalableVideoSender) {
        let dependency_structure = sender.dependency_structure.as_ref();
        let (layer, resolution) = if let (Some(decode_target), Some(dependency_structure)) =
            (self.active_decode_target, dependency_structure)
        {
            let layer = dependency_structure.decode_target_layers.get(decode_target);
            let resolution = layer.and_then(|layer| {
                dependency_structure
                    .resolutions
                    .as_ref()
                    .and_then(|resolutions| resolutions.get(layer.spatial_id as usize))
            });
            (layer, resolution)
        } else {
            (None, None)
        };
        let fraction_sent =
            (self.stats.n_recv > 0).then_some(self.stats.n_sent as f32 / self.stats.n_recv as f32);
        debug!(
            "svc: {:?}: active-target={:?}, send-rate={:?}, stats={:?}, seqnum-offset={:?}, \
            layer={layer:?}, resolution={resolution:?}, fraction-sent={fraction_sent:?}",
            self.demux_id,
            self.active_decode_target,
            self.send_rate.rate(),
            self.stats,
            self.seqnum_offset,
        );
    }
}

impl ScalableVideoSender {
    fn tick(&mut self, now: Instant) {
        self.frame_tracker.do_periodic_cleanup(now);
        self.rate_tracker.update(now);
        if self.activity != SenderActivity::Paused
            && let Some(last_packet_time) = self.last_packet_time
            && now.saturating_duration_since(last_packet_time) >= SENDER_PAUSE_TIMEOUT
        {
            trace!("svc: sender paused");
            self.activity = SenderActivity::Paused;
        }
    }

    fn update_max_inbound_seqnum(&mut self, inbound_seqnum: FullSequenceNumber) -> bool {
        if self.max_inbound_seqnum.is_none_or(|v| v < inbound_seqnum) {
            self.max_inbound_seqnum = Some(inbound_seqnum);
            true
        } else {
            false
        }
    }

    fn update_rate_tracker(
        &mut self,
        incoming_rtp: &rtp::Packet<&[u8]>,
        now: Instant,
    ) -> Result<(), ScalableVideoError> {
        self.last_packet_time = Some(now);
        if self.activity == SenderActivity::Paused {
            trace!("svc: sender resumed");
            self.activity = SenderActivity::Resumed;
        }
        let size = incoming_rtp.size().as_bytes() as usize;
        if self.rate_tracker.push_bytes(size, now).is_err() {
            event!("calling.bandwidth.incoming.rtp_overlimit_bytes.svc", size);
            Err(IncomingVideoLimitExceeded)
        } else {
            Ok(())
        }
    }

    fn get_maximum_video_height(&self) -> Option<VideoHeight> {
        self.decode_targets
            .iter()
            .filter_map(|decode_target| {
                (decode_target.rate > DataRate::ZERO)
                    .then_some(VideoHeight::from(decode_target.resolution.height))
            })
            .max()
    }

    fn get_frame_dependency_structure(
        &self,
        descriptor: &DependencyDescriptor,
    ) -> Result<FrameDependencyDefinition, ScalableVideoError> {
        let dependency_structure = self
            .dependency_structure
            .as_ref()
            .ok_or(DependencyStructureNotAvailable)?;
        let MandatoryDescriptorFields {
            frame_dependency_template_id,
            ..
        } = descriptor.mandatory_fields;
        FrameDependencyDefinition::new(
            dependency_structure,
            descriptor.extended_fields.as_ref(),
            frame_dependency_template_id,
        )
        .map_err(|_| InvalidTemplateId)
    }

    fn handle_packet(
        &mut self,
        incoming_rtp: &rtp::Packet<&[u8]>,
        now: Instant,
    ) -> Result<ExtendedPacketInfo, ScalableVideoError> {
        let (descriptor, _) = incoming_rtp
            .dependency_descriptor
            .as_ref()
            .ok_or(DependencyDescriptorNotAvailable)?;

        let is_new_max_seqnum = self.update_max_inbound_seqnum(incoming_rtp.seqnum());

        let vla_updated = self.update_vla(incoming_rtp);

        // RingRTC only sends VLA updates on keyframes, where any resulting forwarding
        // suppression is resolved by the same packet. An update on a delta frame may
        // suppress forwarding for all receivers until the next keyframe.
        //
        // Note: We will also receive VLAs on spatial layer drops.
        if vla_updated && !descriptor.is_key_frame() {
            event!("calling.svc.vla_updated_on_delta_frame");
        }

        let needs_allocation = self.update_dependency_state(descriptor, vla_updated);

        // Forwarding suppression on a delta frame, whatever the cause (VLA, active decode
        // targets bitmask, ...), stalls all receivers until the next keyframe.
        if needs_allocation && !descriptor.is_key_frame() {
            event!("calling.svc.forwarding_suppressed_on_delta_frame");
        }

        let frame_dependency_definition = self.get_frame_dependency_structure(descriptor)?;

        let MandatoryDescriptorFields {
            start_of_frame,
            end_of_frame,
            frame_number,
            ..
        } = descriptor.mandatory_fields;
        let full_frame_number = expand_frame_number(frame_number, &mut self.max_frame_number);
        let seqnum = incoming_rtp.seqnum();

        let packet_info = PacketInfo {
            frame_number: full_frame_number,
            start_frame_flag: start_of_frame,
            end_frame_flag: end_of_frame,
            seqnum,
        };
        self.frame_tracker.update(now, packet_info)?;

        let sender_resumed = self.activity == SenderActivity::Resumed;
        if sender_resumed {
            self.activity = SenderActivity::Active;
        }

        Ok(ExtendedPacketInfo {
            full_frame_number,
            needs_allocation,
            sender_resumed,
            frame_dependency_definition,
            end_of_frame,
            is_new_max_seqnum,
        })
    }

    fn update_vla(&mut self, incoming_rtp: &rtp::Packet<&[u8]>) -> bool {
        let Some(vla) = incoming_rtp
            .video_layers_allocation
            .as_ref()
            .and_then(|vla| vla.first())
        else {
            return false;
        };
        if Self::vla_differs_significantly(&self.video_layer_allocation, vla) {
            trace!("svc: vla: {vla:?}");
            self.video_layer_allocation = vla.clone();
            return true;
        }
        false
    }

    /// A new VLA is "significant" if it has a different number of spatial layers, if any
    /// spatial layer has a different number of temporal layers, or if any temporal layer's
    /// rate differs from the stored one by more than `VLA_RATE_CHANGE_THRESHOLD_PCT` percent.
    fn vla_differs_significantly(
        old_vla: &RtpStreamAllocation,
        new_vla: &RtpStreamAllocation,
    ) -> bool {
        if old_vla.len() != new_vla.len() {
            return true;
        }
        // WebRTC specific: VLA reports rate allocator targets, where temporal rates are
        // always a fixed geometric fraction of the spatial layer total. Checking the last
        // (highest cumulative) entry is therefore equivalent to checking every temporal
        // layer individually.
        old_vla.iter().zip(new_vla).any(|(old_layer, new_layer)| {
            if old_layer.temporal_layer_rates.len() != new_layer.temporal_layer_rates.len() {
                true
            } else {
                match (
                    old_layer.temporal_layer_rates.last(),
                    new_layer.temporal_layer_rates.last(),
                ) {
                    (Some(&old_rate), Some(&new_rate)) => {
                        let old_bps = old_rate.as_bps();
                        let new_bps = new_rate.as_bps();
                        if old_bps == 0 {
                            new_bps != 0
                        } else {
                            // The extension parser ensures that the rates are limited to
                            // MAX_TEMPORAL_LAYER_RATE (10 mbps). Therefore, the following
                            // calculation will not overflow.
                            old_bps.abs_diff(new_bps) * 100
                                > old_bps * VLA_RATE_CHANGE_THRESHOLD_PCT
                        }
                    }
                    _ => false,
                }
            }
        })
    }

    fn update_decode_targets(&mut self) -> Result<bool, ScalableVideoError> {
        let vla = &self.video_layer_allocation;
        if vla.is_empty() {
            return Ok(false);
        }
        let (Some(dependency_structure), Some(bitmask)) = (
            self.dependency_structure.as_ref(),
            self.active_decode_targets_bitmask.bitmask(),
        ) else {
            return Ok(false);
        };
        let (Some(chain_indices), Some(resolutions)) = (
            dependency_structure.decode_target_chain_indices.as_ref(),
            dependency_structure.resolutions.as_ref(),
        ) else {
            return Ok(false);
        };

        let n = dependency_structure.decode_target_count;
        if dependency_structure.decode_target_layers.len() < n || chain_indices.len() < n {
            return Err(InconsistentState);
        }

        let mut targets = DecodeTargetInfoList::default();
        for i in 0..n {
            let layer = dependency_structure.decode_target_layers[i];
            let spatial_id = layer.spatial_id as usize;
            if spatial_id >= vla.len() {
                break;
            }
            let resolution = *(resolutions
                .get(layer.spatial_id as usize)
                .ok_or(InconsistentState)?);
            let rate = if (bitmask & (1 << i)) != 0 {
                let spatial_layer = &vla[spatial_id];
                *(spatial_layer
                    .temporal_layer_rates
                    .get(layer.temporal_id as usize)
                    .ok_or(InconsistentState)?)
            } else {
                DataRate::ZERO
            };
            let chain_index = chain_indices[i] as usize;
            targets.push(DecodeTargetInfo {
                rate,
                resolution,
                chain_index,
            });
        }

        let targets_updated = if targets != self.decode_targets {
            trace!("svc: targets updated: {targets:?}");
            self.decode_targets = targets;
            true
        } else {
            false
        };

        Ok(targets_updated)
    }

    fn update_dependency_state(
        &mut self,
        descriptor: &DependencyDescriptor,
        vla_updated: bool,
    ) -> bool {
        let mut needs_update = vla_updated;

        if let Some(ExtendedDescriptorFields {
            template_dependency_structure: dependency_structure,
            active_decode_targets_bitmask: bitmask,
            ..
        }) = descriptor.extended_fields.as_ref()
        {
            if dependency_structure.is_some() {
                needs_update = true;
                trace!("svc: dependency structure: {dependency_structure:?}");
                self.dependency_structure = dependency_structure.clone();
                self.needs_keyframe = false;
            }
            if (bitmask.is_available() || bitmask.is_all_implicitly_active())
                && self.active_decode_targets_bitmask != *bitmask
            {
                needs_update = true;
                trace!("svc: bitmask: {bitmask:?}");
                self.active_decode_targets_bitmask = *bitmask;
            }
        }
        if !needs_update {
            return false;
        }
        match self.update_decode_targets() {
            Ok(targets_updated) => targets_updated,
            Err(e) => {
                // Keep processing the packet (it's usually the keyframe's first packet), but
                // stop the allocator from using the stale decode targets until the next
                // structure or bitmask triggers another rebuild.
                event!("calling.svc.inbound.inconsistent_state");
                warn!("svc: failed to update decode targets: {e}");
                self.active_decode_targets_bitmask = ActiveDecodeTargetsBitmask::Uninitialized;
                self.needs_keyframe = true;
                false
            }
        }
    }

    fn is_chain_intact(
        &self,
        decode_target: DecodeTarget,
        frame_number: FullFrameNumber,
        frame_dep: &FrameDependencyDefinition,
    ) -> Result<bool, ScalableVideoError> {
        let chain_index = self
            .decode_targets
            .get(decode_target)
            .ok_or(InconsistentState)?
            .chain_index;
        let frame_delta = match frame_dep.custom_chains.as_ref() {
            Some(chains) => chains.get(chain_index).ok_or(InconsistentState)?,
            None => {
                let template = frame_dep.template();
                template.chains.get(chain_index).ok_or(InconsistentState)?
            }
        };
        if *frame_delta == 0 {
            Ok(true)
        } else {
            let frame_number = frame_number
                .checked_sub(*frame_delta as FullFrameNumber)
                .ok_or(InconsistentState)?;
            Ok(self.frame_tracker.is_complete(frame_number))
        }
    }
}

#[cfg(test)]
mod tests {
    use calling_common::{DataRate, DemuxId, Duration, Instant};
    use smallvec::smallvec;

    use crate::{
        rtp::{
            ActiveDecodeTargetsBitmask, DependencyDescriptor, Dti, ExtendedDescriptorFields,
            Fdiffs, Layer, MandatoryDescriptorFields, Packet, Resolution, RtpStreamAllocation,
            SpatialLayer, Template, TemplateDependencyStructure, TemplateDependencyStructureFields,
            VP8_PAYLOAD_TYPE,
        },
        svc::{
            DecodeTargetInfo, DecodeTargetInfoList, SENDER_PAUSE_TIMEOUT,
            ScalableVideoError::{
                ActiveDecodeTargetsBitmaskNotAvailable, DependencyDescriptorNotAvailable,
                DependencyStructureNotAvailable, IncomingVideoLimitExceeded, InconsistentState,
                InvalidDemuxId,
            },
            ScalableVideoSender, ScalableVideoState, SenderActivity,
        },
    };

    const DEMUX_A: DemuxId = DemuxId::from_const(16);
    const DEMUX_B: DemuxId = DemuxId::from_const(32);

    /// Minimal L1T1 structure: 1 spatial layer, 1 temporal layer, 1 decode target, 1 chain.
    /// The single template marks the decode target as Required with chain delta 0 (always intact).
    fn make_l1t1_structure() -> TemplateDependencyStructure {
        TemplateDependencyStructure::new(TemplateDependencyStructureFields {
            template_id_offset: 0,
            decode_target_count: 1,
            chain_count: 1,
            max_layer: Layer::zero(),
            layers: [Layer::zero()].into(),
            templates: vec![Template {
                layer: Layer::zero(),
                dtis: [Dti::Required].into(),
                fdiffs: Fdiffs::default(),
                chains: [0u8].into(),
            }],
            decode_target_layers: [Layer::zero()].into(),
            decode_target_chain_indices: Some([0u8].into()),
            resolutions: Some(
                [Resolution {
                    width: 640,
                    height: 360,
                }]
                .into(),
            ),
        })
    }

    /// Like `make_l1t1_structure` but the template marks the decode target as Switch.
    fn make_l1t1_structure_switch() -> TemplateDependencyStructure {
        TemplateDependencyStructure::new(TemplateDependencyStructureFields {
            template_id_offset: 0,
            decode_target_count: 1,
            chain_count: 1,
            max_layer: Layer::zero(),
            layers: [Layer::zero()].into(),
            templates: vec![Template {
                layer: Layer::zero(),
                dtis: [Dti::Switch].into(),
                fdiffs: Fdiffs::default(),
                chains: [0u8].into(),
            }],
            decode_target_layers: [Layer::zero()].into(),
            decode_target_chain_indices: Some([0u8].into()),
            resolutions: Some(
                [Resolution {
                    width: 640,
                    height: 360,
                }]
                .into(),
            ),
        })
    }

    fn make_keyframe_packet(
        seqnum: u64,
        frame_number: u16,
        structure: TemplateDependencyStructure,
        vla: Option<Vec<RtpStreamAllocation>>,
    ) -> Packet<Vec<u8>> {
        let descriptor = DependencyDescriptor {
            mandatory_fields: MandatoryDescriptorFields {
                start_of_frame: true,
                end_of_frame: true,
                frame_dependency_template_id: 0,
                frame_number,
            },
            extended_fields: Some(ExtendedDescriptorFields {
                template_dependency_structure: Some(structure),
                active_decode_targets_bitmask: ActiveDecodeTargetsBitmask::Available {
                    bitmask: 1,
                    size: 1,
                },
                ..Default::default()
            }),
        };
        let mut packet = Packet::with_dependency_descriptor(
            VP8_PAYLOAD_TYPE,
            seqnum,
            0,
            0x12345678,
            descriptor,
            &[],
        );
        packet.video_layers_allocation = vla;
        packet
    }

    fn make_delta_packet(seqnum: u64, frame_number: u16) -> Packet<Vec<u8>> {
        let descriptor = DependencyDescriptor {
            mandatory_fields: MandatoryDescriptorFields {
                start_of_frame: true,
                end_of_frame: true,
                frame_dependency_template_id: 0,
                frame_number,
            },
            extended_fields: None,
        };
        Packet::with_dependency_descriptor(VP8_PAYLOAD_TYPE, seqnum, 0, 0x12345678, descriptor, &[])
    }

    fn make_vla(kbps: u64) -> Vec<RtpStreamAllocation> {
        vec![vec![SpatialLayer {
            temporal_layer_rates: vec![DataRate::from_kbps(kbps)],
            size: None,
        }]]
    }

    fn make_packet(
        seqnum: u64,
        frame_number: u16,
        template_id: u8,
        start: bool,
        end: bool,
    ) -> Packet<Vec<u8>> {
        let descriptor = DependencyDescriptor {
            mandatory_fields: MandatoryDescriptorFields {
                start_of_frame: start,
                end_of_frame: end,
                frame_dependency_template_id: template_id,
                frame_number,
            },
            extended_fields: None,
        };
        Packet::with_dependency_descriptor(VP8_PAYLOAD_TYPE, seqnum, 0, 0x12345678, descriptor, &[])
    }

    /// 3-DT, 3-chain structure for intermediate-layer downgrade tests.
    /// Template 0: DTI=[Switch, Switch, Switch], chain deltas=[0, 0, 0] (all intact).
    /// Template 1: DTI=[Required, Required, Required], chain deltas=[0, 0, 1]
    /// (DT2 chain references previous frame).
    fn make_3dt_chain_structure() -> TemplateDependencyStructure {
        TemplateDependencyStructure::new(TemplateDependencyStructureFields {
            template_id_offset: 0,
            decode_target_count: 3,
            chain_count: 3,
            max_layer: Layer::zero(),
            layers: [Layer::zero(), Layer::zero(), Layer::zero()].into(),
            templates: vec![
                Template {
                    layer: Layer::zero(),
                    dtis: [Dti::Switch, Dti::Switch, Dti::Switch].into(),
                    fdiffs: Fdiffs::default(),
                    chains: [0u8, 0u8, 0u8].into(),
                },
                Template {
                    layer: Layer::zero(),
                    dtis: [Dti::Required, Dti::Required, Dti::Required].into(),
                    fdiffs: Fdiffs::default(),
                    chains: [0u8, 0u8, 1u8].into(),
                },
                Template {
                    layer: Layer::zero(),
                    dtis: [Dti::Required, Dti::Required, Dti::Required].into(),
                    fdiffs: Fdiffs::default(),
                    chains: [0u8, 0u8, 1u8].into(),
                },
            ],
            decode_target_layers: [Layer::zero(), Layer::zero(), Layer::zero()].into(),
            decode_target_chain_indices: Some([0u8, 1u8, 2u8].into()),
            resolutions: Some(
                [Resolution {
                    width: 640,
                    height: 360,
                }]
                .into(),
            ),
        })
    }

    /// 3-DT structure for exercising chain breaks. Decode target N uses chain N.
    ///
    /// - Template 0 (the one `make_keyframe_packet_3dt` uses): every chain intact.
    /// - Template 1: DT2's chain has frame delta 1 while DT0's and DT1's stay intact, so a
    ///   frame dispatched without its predecessor breaks only DT2.
    /// - Template 2: every chain has frame delta 1, so no target survives.
    ///
    /// Every template marks all targets `Switch`, because `on_chain_broken` is only reachable
    /// when a pending switch commits on the same frame whose chain turns out to be broken.
    fn make_3dt_chain_break_structure() -> TemplateDependencyStructure {
        let switchable = |chains: [u8; 3]| Template {
            layer: Layer::zero(),
            dtis: [Dti::Switch, Dti::Switch, Dti::Switch].into(),
            fdiffs: Fdiffs::default(),
            chains: chains.into(),
        };
        TemplateDependencyStructure::new(TemplateDependencyStructureFields {
            template_id_offset: 0,
            decode_target_count: 3,
            chain_count: 3,
            max_layer: Layer::zero(),
            layers: [Layer::zero(), Layer::zero(), Layer::zero()].into(),
            templates: vec![
                switchable([0, 0, 0]),
                switchable([0, 0, 1]),
                switchable([1, 1, 1]),
            ],
            decode_target_layers: [Layer::zero(), Layer::zero(), Layer::zero()].into(),
            decode_target_chain_indices: Some([0u8, 1u8, 2u8].into()),
            resolutions: Some(
                [Resolution {
                    width: 640,
                    height: 360,
                }]
                .into(),
            ),
        })
    }

    fn make_keyframe_packet_3dt(
        seqnum: u64,
        frame_number: u16,
        structure: TemplateDependencyStructure,
    ) -> Packet<Vec<u8>> {
        let descriptor = DependencyDescriptor {
            mandatory_fields: MandatoryDescriptorFields {
                start_of_frame: true,
                end_of_frame: true,
                frame_dependency_template_id: 0,
                frame_number,
            },
            extended_fields: Some(ExtendedDescriptorFields {
                template_dependency_structure: Some(structure),
                active_decode_targets_bitmask: ActiveDecodeTargetsBitmask::Available {
                    bitmask: 0b111,
                    size: 3,
                },
                ..Default::default()
            }),
        };
        let mut packet = Packet::with_dependency_descriptor(
            VP8_PAYLOAD_TYPE,
            seqnum,
            0,
            0x12345678,
            descriptor,
            &[],
        );
        packet.video_layers_allocation = Some(vec![vec![SpatialLayer {
            temporal_layer_rates: vec![DataRate::from_kbps(500)],
            size: None,
        }]]);
        packet
    }

    /// 1-DT, 2-template structure. Template 0 has Switch DTI (keyframe / switch-point);
    /// template 1 has Required DTI (delta frames). Used to test Required-DTI forwarding.
    fn make_switch_then_required_structure() -> TemplateDependencyStructure {
        TemplateDependencyStructure::new(TemplateDependencyStructureFields {
            template_id_offset: 0,
            decode_target_count: 1,
            chain_count: 1,
            max_layer: Layer::zero(),
            layers: [Layer::zero(), Layer::zero()].into(),
            templates: vec![
                Template {
                    layer: Layer::zero(),
                    dtis: [Dti::Switch].into(),
                    fdiffs: Fdiffs::default(),
                    chains: [0u8].into(),
                },
                Template {
                    layer: Layer::zero(),
                    dtis: [Dti::Required].into(),
                    fdiffs: Fdiffs::default(),
                    chains: [0u8].into(),
                },
            ],
            decode_target_layers: [Layer::zero()].into(),
            decode_target_chain_indices: Some([0u8].into()),
            resolutions: Some(
                [Resolution {
                    width: 640,
                    height: 360,
                }]
                .into(),
            ),
        })
    }

    /// 2-DT, 2-template structure for testing `Dti::NotPresent` and mid-frame switch deferral.
    /// Template 0: DT0=Switch, DT1=NotPresent (only DT0 receives these packets).
    /// Template 1: DT0=Switch, DT1=Switch (both DTs can switch / receive these packets).
    fn make_2dt_structure() -> TemplateDependencyStructure {
        TemplateDependencyStructure::new(TemplateDependencyStructureFields {
            template_id_offset: 0,
            decode_target_count: 2,
            chain_count: 2,
            max_layer: Layer::zero(),
            layers: [Layer::zero(), Layer::zero()].into(),
            templates: vec![
                Template {
                    layer: Layer::zero(),
                    dtis: [Dti::Switch, Dti::NotPresent].into(),
                    fdiffs: Fdiffs::default(),
                    chains: [0u8, 0u8].into(),
                },
                Template {
                    layer: Layer::zero(),
                    dtis: [Dti::Switch, Dti::Switch].into(),
                    fdiffs: Fdiffs::default(),
                    chains: [0u8, 0u8].into(),
                },
            ],
            decode_target_layers: [Layer::zero(), Layer::zero()].into(),
            decode_target_chain_indices: Some([0u8, 1u8].into()),
            resolutions: Some(
                [
                    Resolution {
                        width: 640,
                        height: 360,
                    },
                    Resolution {
                        width: 1280,
                        height: 720,
                    },
                ]
                .into(),
            ),
        })
    }

    /// Keyframe using template 1 (Switch for both DTs) with a 2-DT active bitmask.
    fn make_keyframe_packet_2dt(
        seqnum: u64,
        frame_number: u16,
        structure: TemplateDependencyStructure,
    ) -> Packet<Vec<u8>> {
        let descriptor = DependencyDescriptor {
            mandatory_fields: MandatoryDescriptorFields {
                start_of_frame: true,
                end_of_frame: true,
                frame_dependency_template_id: 1,
                frame_number,
            },
            extended_fields: Some(ExtendedDescriptorFields {
                template_dependency_structure: Some(structure),
                active_decode_targets_bitmask: ActiveDecodeTargetsBitmask::Available {
                    bitmask: 0b11,
                    size: 2,
                },
                ..Default::default()
            }),
        };
        let mut packet = Packet::with_dependency_descriptor(
            VP8_PAYLOAD_TYPE,
            seqnum,
            0,
            0x12345678,
            descriptor,
            &[],
        );
        packet.video_layers_allocation = Some(vec![vec![SpatialLayer {
            temporal_layer_rates: vec![DataRate::from_kbps(500)],
            size: None,
        }]]);
        packet
    }

    // === Receiver management ===

    #[test]
    fn test_add_receiver_sets_needs_keyframe() {
        let mut state = ScalableVideoState::default();
        assert!(!state.needs_keyframe());
        state.add_receiver(DEMUX_A, Instant::now());
        assert!(state.needs_keyframe());
    }

    #[test]
    fn test_keyframe_clears_needs_keyframe() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.handle_packet(&kf.borrow(), Instant::now()).unwrap();
        assert!(!state.needs_keyframe());
    }

    #[test]
    fn test_add_second_receiver_re_sets_needs_keyframe() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.handle_packet(&kf.borrow(), Instant::now()).unwrap();
        assert!(!state.needs_keyframe());
        state.add_receiver(DEMUX_B, Instant::now());
        assert!(state.needs_keyframe());
    }

    // === sender pause ===

    #[test]
    fn test_silent_sender_pauses_and_resumes() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.update_incoming_rate(&kf.borrow(), now).unwrap();
        state.handle_packet(&kf.borrow(), now).unwrap();

        state.tick(now + SENDER_PAUSE_TIMEOUT - Duration::from_millis(1));
        assert_eq!(state.sender.activity, SenderActivity::Active);
        state.tick(now + SENDER_PAUSE_TIMEOUT);
        assert_eq!(state.sender.activity, SenderActivity::Paused);
        assert!(state.get_decode_targets().is_empty());

        let later = now + SENDER_PAUSE_TIMEOUT * 2;
        let delta = make_delta_packet(2, 1);
        state.update_incoming_rate(&delta.borrow(), later).unwrap();
        assert_eq!(state.sender.activity, SenderActivity::Resumed);
        assert_eq!(state.get_decode_targets().len(), 1);
        assert!(
            state
                .handle_packet(&delta.borrow(), later)
                .unwrap()
                .sender_resumed
        );
        assert_eq!(state.sender.activity, SenderActivity::Active);

        // Only the first packet after the pause reports the resume.
        let delta = make_delta_packet(3, 2);
        state.update_incoming_rate(&delta.borrow(), later).unwrap();
        assert!(
            !state
                .handle_packet(&delta.borrow(), later)
                .unwrap()
                .sender_resumed
        );
    }

    #[test]
    fn test_paused_sender_defers_keyframe_request() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.update_incoming_rate(&kf.borrow(), now).unwrap();
        state.handle_packet(&kf.borrow(), now).unwrap();
        state.tick(now + SENDER_PAUSE_TIMEOUT);

        // A receiver joining during the pause doesn't trigger PLIs to a sender with no frames.
        state.add_receiver(DEMUX_A, now + SENDER_PAUSE_TIMEOUT);
        assert!(!state.needs_keyframe());

        // The deferred request goes out as soon as the sender is back.
        let delta = make_delta_packet(2, 1);
        state
            .update_incoming_rate(&delta.borrow(), now + SENDER_PAUSE_TIMEOUT * 2)
            .unwrap();
        assert!(state.needs_keyframe());
    }

    #[test]
    fn test_resume_survives_failed_packet() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.update_incoming_rate(&kf.borrow(), now).unwrap();
        state.handle_packet(&kf.borrow(), now).unwrap();
        state.tick(now + SENDER_PAUSE_TIMEOUT);

        // A packet that fails handling still ends the pause, so the key frame needed to
        // recover can be requested.
        let later = now + SENDER_PAUSE_TIMEOUT * 2;
        let bad = Packet::with_empty_tag(VP8_PAYLOAD_TYPE, 2, 0, 0x12345678, None, None, &[]);
        state.update_incoming_rate(&bad.borrow(), later).unwrap();
        assert!(state.handle_packet(&bad.borrow(), later).is_err());
        assert_eq!(state.sender.activity, SenderActivity::Resumed);
        assert!(state.needs_keyframe());

        // The resume is reported by the next successfully handled packet.
        let delta = make_delta_packet(3, 1);
        state.update_incoming_rate(&delta.borrow(), later).unwrap();
        assert!(
            state
                .handle_packet(&delta.borrow(), later)
                .unwrap()
                .sender_resumed
        );
        assert_eq!(state.sender.activity, SenderActivity::Active);
    }

    // === handle_packet errors ===

    #[test]
    fn test_handle_packet_without_dependency_descriptor_returns_error() {
        let mut state = ScalableVideoState::default();
        let packet = Packet::with_empty_tag(VP8_PAYLOAD_TYPE, 100, 0, 0x12345678, None, None, &[]);
        assert!(matches!(
            state.handle_packet(&packet.borrow(), Instant::now()),
            Err(DependencyDescriptorNotAvailable)
        ));
    }

    #[test]
    fn test_handle_packet_without_prior_structure_returns_error() {
        let mut state = ScalableVideoState::default();
        // Delta packet with no extended fields and no prior dependency structure.
        let delta = make_delta_packet(100, 1);
        assert!(matches!(
            state.handle_packet(&delta.borrow(), Instant::now()),
            Err(DependencyStructureNotAvailable)
        ));
    }

    /// A keyframe whose VLA doesn't match its structure is still accepted, but the sender's
    /// bitmask is reset and a keyframe requested. A consistent keyframe then recovers.
    #[test]
    fn test_handle_packet_inconsistent_decode_targets_keeps_packet() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();

        // L1T1 structure with decode target 0 active, but the VLA has no temporal layer rates.
        let bad_vla = vec![vec![SpatialLayer {
            temporal_layer_rates: vec![],
            size: None,
        }]];
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(bad_vla));
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        assert!(!ext.needs_allocation);
        assert!(state.needs_keyframe());
        assert!(
            state
                .sender
                .active_decode_targets_bitmask
                .is_uninitialized()
        );
        assert!(state.get_decode_targets().is_empty());

        let kf = make_keyframe_packet(2, 1, make_l1t1_structure(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        assert!(ext.needs_allocation);
        assert!(!state.needs_keyframe());
        assert_eq!(state.get_decode_targets().len(), 1);
    }

    // === update_decode_target_for_receiver errors ===

    #[test]
    fn test_update_decode_target_invalid_demux_id() {
        let mut state = ScalableVideoState::default();
        // Process a keyframe so the sender bitmask is initialized — the bitmask check
        // happens before the receiver lookup, so we need a valid bitmask to reach
        // the InvalidDemuxId error path.
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.handle_packet(&kf.borrow(), Instant::now()).unwrap();
        // DEMUX_B was never added as a receiver.
        assert_eq!(
            state.set_decode_target_for_receiver(DEMUX_B, Some(0)),
            Err(InvalidDemuxId(DEMUX_B))
        );
    }

    #[test]
    fn test_update_decode_target_no_active_bitmask() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        // No keyframe processed yet; sender bitmask is Uninitialized.
        assert_eq!(
            state.set_decode_target_for_receiver(DEMUX_A, Some(0)),
            Err(ActiveDecodeTargetsBitmaskNotAvailable)
        );
    }

    #[test]
    fn test_update_decode_target_out_of_bounds() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.handle_packet(&kf.borrow(), Instant::now()).unwrap();
        // size=1, so index 1 is out of bounds
        assert_eq!(
            state.set_decode_target_for_receiver(DEMUX_A, Some(1)),
            Err(InconsistentState)
        );
    }

    #[test]
    fn test_update_decode_target_none_clears_target() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        let now = Instant::now();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state.set_decode_target_for_receiver(DEMUX_A, None).unwrap();
        // After clearing, packets should not be forwarded.
        let delta = make_delta_packet(2, 1);
        let ext = state.handle_packet(&delta.borrow(), now).unwrap();
        let forwarded = state.dispatch_packet(&delta.borrow(), ext, now);
        assert!(forwarded.is_empty());
        // ...and the sender must not be asked for a keyframe the receiver has no use for.
        assert!(!state.needs_keyframe());
    }

    // === Keyframe requests from receivers without a decode target ===

    /// A receiver the allocator stops forwarding to (e.g. an off-screen tile) must not keep
    /// asking the sender for keyframes: every client receives from every SVC sender, so a
    /// single paused receiver would otherwise keep the sender producing keyframes for all.
    #[test]
    fn test_paused_receiver_does_not_request_keyframe() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        let forwarded = state.dispatch_packet(&kf.borrow(), ext, now);
        assert!(!forwarded.is_empty());
        assert!(!state.needs_keyframe());

        state.set_decode_target_for_receiver(DEMUX_A, None).unwrap();
        for frame_number in 1..=3 {
            let delta = make_delta_packet(frame_number as u64 + 1, frame_number);
            let ext = state.handle_packet(&delta.borrow(), now).unwrap();
            let forwarded = state.dispatch_packet(&delta.borrow(), ext, now);
            assert!(forwarded.is_empty());
        }
        assert!(!state.needs_keyframe());
    }

    /// A receiver that has not been allocated a decode target yet has nothing to switch to, so
    /// a keyframe would be wasted. `add_receiver` asks for one up front, and the pending switch
    /// asks again once the allocator arms a target.
    #[test]
    fn test_unallocated_receiver_does_not_request_keyframe() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        let forwarded = state.dispatch_packet(&kf.borrow(), ext, now);
        assert!(forwarded.is_empty());

        for frame_number in 1..=3 {
            let delta = make_delta_packet(frame_number as u64 + 1, frame_number);
            let ext = state.handle_packet(&delta.borrow(), now).unwrap();
            state.dispatch_packet(&delta.borrow(), ext, now);
        }
        assert!(!state.needs_keyframe());
    }

    /// A receiver with a decode target armed but no active target can only start forwarding on
    /// a keyframe, so a delta frame must request one.
    #[test]
    fn test_armed_receiver_without_active_target_requests_keyframe() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        assert!(!state.needs_keyframe());

        let delta = make_delta_packet(2, 1);
        let ext = state.handle_packet(&delta.borrow(), now).unwrap();
        let forwarded = state.dispatch_packet(&delta.borrow(), ext, now);

        assert!(forwarded.is_empty());
        assert!(state.needs_keyframe());
        let receiver = state.receivers.get(DEMUX_A).unwrap();
        assert_eq!(receiver.active_decode_target, None);
        assert_eq!(receiver.switch_decode_target, Some(0));
    }

    // === Decode target re-selection ===

    /// Brings a receiver to a steady state over a 2-DT structure: DT0 active, no pending switch.
    fn state_with_active_dt0() -> ScalableVideoState {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        // Arm DT0 before dispatching the keyframe so dispatching it completes the initial
        // switch (see note in test_dispatch_packet_required_dti_forwarded).
        let kf = make_keyframe_packet_2dt(1, 0, make_2dt_structure());
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state.dispatch_packet(&kf.borrow(), ext, now);

        let receiver = state.receivers.get(DEMUX_A).unwrap();
        assert_eq!(receiver.active_decode_target, Some(0));
        assert_eq!(receiver.switch_decode_target, None);

        state
    }

    #[test]
    fn test_reselecting_active_decode_target_arms_no_switch() {
        let mut state = state_with_active_dt0();
        let bitmask_before = state
            .receivers
            .get(DEMUX_A)
            .unwrap()
            .active_decode_target_bitmask;

        // Steady state: the allocator re-selects the target already being forwarded on every
        // pass. That must not arm a switch -- switch_decode_target() cannot clear a switch
        // that equals the active target, so it would stay pending for the life of the call.
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();

        let receiver = state.receivers.get(DEMUX_A).unwrap();
        assert_eq!(receiver.switch_decode_target, None);
        assert_eq!(receiver.active_decode_target, Some(0));
        assert_eq!(receiver.active_decode_target_bitmask, bitmask_before);
    }

    #[test]
    fn test_reselecting_active_decode_target_drops_pending_switch() {
        let mut state = state_with_active_dt0();

        // Arm an upgrade to DT1, then have the allocator re-select DT0 before the switch point
        // arrives. The upgrade has been superseded and must not survive.
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(1))
            .unwrap();
        assert_eq!(
            state.receivers.get(DEMUX_A).unwrap().switch_decode_target,
            Some(1)
        );

        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();

        let receiver = state.receivers.get(DEMUX_A).unwrap();
        assert_eq!(receiver.switch_decode_target, None);
        assert_eq!(
            receiver.switch_decode_target_bitmask,
            ActiveDecodeTargetsBitmask::Uninitialized
        );
        assert_eq!(receiver.active_decode_target, Some(0));
    }

    #[test]
    fn test_requesting_different_decode_target_arms_switch() {
        let mut state = state_with_active_dt0();

        state
            .set_decode_target_for_receiver(DEMUX_A, Some(1))
            .unwrap();

        let receiver = state.receivers.get(DEMUX_A).unwrap();
        assert_eq!(receiver.switch_decode_target, Some(1));
        // v = 1 << 1 = 2, so the bitmask is 2 | 1 over a 2-DT structure.
        assert_eq!(
            receiver.switch_decode_target_bitmask,
            ActiveDecodeTargetsBitmask::Available {
                bitmask: 0b11,
                size: 2,
            }
        );
        // Arming a switch must leave the active target alone until the switch point.
        assert_eq!(receiver.active_decode_target, Some(0));
    }

    // === Dispatch / forwarding pipeline ===

    #[test]
    fn test_dispatch_packet_no_receivers_returns_empty() {
        let mut state = ScalableVideoState::default();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf.borrow(), Instant::now()).unwrap();
        let forwarded = state.dispatch_packet(&kf.borrow(), ext, Instant::now());
        assert!(forwarded.is_empty());
    }

    #[test]
    fn test_dispatch_packet_required_dti_forwarded() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        let now = Instant::now();
        // Keyframe uses template 0 (Switch) to establish the decode target. Arm the
        // receiver before dispatching the keyframe so dispatching it completes the
        // initial switch: `is_key_frame()` requires the triggering packet itself to
        // carry the dependency structure for a receiver's very first activation.
        let kf = make_keyframe_packet(
            1,
            0,
            make_switch_then_required_structure(),
            Some(make_vla(500)),
        );
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state.dispatch_packet(&kf.borrow(), ext, now);

        // Template 1 (Required): should be forwarded to the receiver.
        let required_pkt = make_packet(2, 1, 1, true, true);
        let ext = state.handle_packet(&required_pkt.borrow(), now).unwrap();
        let forwarded = state.dispatch_packet(&required_pkt.borrow(), ext, now);

        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0, DEMUX_A);
    }

    #[test]
    fn test_dispatch_packet_switch_dti_forwarded() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        let now = Instant::now();
        // Use a structure with Switch DTI; the receiver should still receive the packet.
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure_switch(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        // Dispatching the keyframe itself completes the initial switch (see note above).
        state.dispatch_packet(&kf.borrow(), ext, now);

        let delta = make_delta_packet(2, 1);
        let ext = state.handle_packet(&delta.borrow(), now).unwrap();
        let forwarded = state.dispatch_packet(&delta.borrow(), ext, now);

        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0, DEMUX_A);
    }

    #[test]
    fn test_dispatch_packet_multiple_receivers() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        state.add_receiver(DEMUX_B, Instant::now());
        let now = Instant::now();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure_switch(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_B, Some(0))
            .unwrap();
        // Dispatching the keyframe itself completes the initial switch for both
        // receivers (see note in test_dispatch_packet_required_dti_forwarded).
        state.dispatch_packet(&kf.borrow(), ext, now);

        let delta = make_delta_packet(2, 1);
        let ext = state.handle_packet(&delta.borrow(), now).unwrap();
        let forwarded = state.dispatch_packet(&delta.borrow(), ext, now);

        assert_eq!(forwarded.len(), 2);
        let demux_ids: std::collections::HashSet<_> = forwarded.iter().map(|(id, _)| *id).collect();
        assert!(demux_ids.contains(&DEMUX_A));
        assert!(demux_ids.contains(&DEMUX_B));
    }

    #[test]
    fn test_remove_receiver_stops_forwarding() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        let now = Instant::now();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure_switch(), Some(make_vla(500)));
        state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state.remove_receiver(DEMUX_A);

        let delta = make_delta_packet(2, 1);
        let ext = state.handle_packet(&delta.borrow(), now).unwrap();
        let forwarded = state.dispatch_packet(&delta.borrow(), ext, now);
        assert!(forwarded.is_empty());
    }

    #[test]
    fn test_dispatch_seqnum_increments_per_packet() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        let now = Instant::now();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure_switch(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        // Dispatching the keyframe itself completes the initial switch (see note in
        // test_dispatch_packet_required_dti_forwarded).
        state.dispatch_packet(&kf.borrow(), ext, now);

        let delta1 = make_delta_packet(2, 1);
        let ext1 = state.handle_packet(&delta1.borrow(), now).unwrap();
        let fwd1 = state.dispatch_packet(&delta1.borrow(), ext1, now);
        let seqnum1 = fwd1[0].1.seqnum();

        let delta2 = make_delta_packet(3, 2);
        let ext2 = state.handle_packet(&delta2.borrow(), now).unwrap();
        let fwd2 = state.dispatch_packet(&delta2.borrow(), ext2, now);
        let seqnum2 = fwd2[0].1.seqnum();

        assert_eq!(seqnum2, seqnum1 + 1);
    }

    #[test]
    fn test_late_dropped_packet_does_not_reuse_an_emitted_seqnum() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        let kf = make_keyframe_packet(1, 0, make_l1t1_structure_switch(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state.dispatch_packet(&kf.borrow(), ext, now);

        let delta1 = make_delta_packet(2, 1);
        let ext1 = state.handle_packet(&delta1.borrow(), now).unwrap();
        state.dispatch_packet(&delta1.borrow(), ext1, now);

        let delta2 = make_delta_packet(3, 2);
        let ext2 = state.handle_packet(&delta2.borrow(), now).unwrap();
        let fwd2 = state.dispatch_packet(&delta2.borrow(), ext2, now);
        let emitted = fwd2[0].1.seqnum();

        // Frame 1 arrives again, after frame 2 has already been forwarded. It is dropped as a
        // stale frame, but it is NOT a new max inbound seqnum, so it must not advance
        // seqnum_offset: the packets it would renumber are already on the wire, and
        // decrementing their successors would reuse an outbound seqnum that has been sent.
        let late = make_delta_packet(2, 1);
        let ext_late = state.handle_packet(&late.borrow(), now).unwrap();
        assert!(!ext_late.is_new_max_seqnum);
        let fwd_late = state.dispatch_packet(&late.borrow(), ext_late, now);
        assert!(fwd_late.is_empty());

        let delta3 = make_delta_packet(4, 3);
        let ext3 = state.handle_packet(&delta3.borrow(), now).unwrap();
        let fwd3 = state.dispatch_packet(&delta3.borrow(), ext3, now);

        assert_eq!(fwd3[0].1.seqnum(), emitted + 1);
    }

    #[test]
    fn test_receiver_added_mid_stream_gets_reorder_headroom() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        let kf = make_keyframe_packet(1, 0, make_l1t1_structure_switch(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state.dispatch_packet(&kf.borrow(), ext, now);

        // Run the stream forward so the sender's max inbound seqnum is well clear of zero.
        for seqnum in 2..=10u64 {
            let delta = make_delta_packet(seqnum, seqnum as u16 - 1);
            let ext = state.handle_packet(&delta.borrow(), now).unwrap();
            state.dispatch_packet(&delta.borrow(), ext, now);
        }
        let max_at_join = 10u64;

        // A receiver joining now is seeded with an offset of max - PACKET_BUFFER_SIZE, leaving
        // headroom so that a packet yielded a few positions late still maps above zero instead
        // of saturating to 0 and colliding with its neighbours.
        state.add_receiver(DEMUX_B, now);
        state
            .set_decode_target_for_receiver(DEMUX_B, Some(0))
            .unwrap();

        // A new receiver can only switch on a keyframe, so send one; it carries the same
        // structure and VLA, so it does not force a reallocation.
        let kf2 = make_keyframe_packet(11, 10, make_l1t1_structure_switch(), Some(make_vla(500)));
        let ext2 = state.handle_packet(&kf2.borrow(), now).unwrap();
        let fwd = state.dispatch_packet(&kf2.borrow(), ext2, now);

        let (_, packet_b) = fwd
            .iter()
            .find(|(demux_id, _)| *demux_id == DEMUX_B)
            .expect("the new receiver should be forwarding after the keyframe");
        assert_eq!(
            packet_b.seqnum(),
            11 - (max_at_join - super::PACKET_BUFFER_SIZE as u64)
        );
        assert!(packet_b.seqnum() > 0);
    }

    #[test]
    fn test_get_decode_targets_populated_after_keyframe() {
        let mut state = ScalableVideoState::default();
        let now = Instant::now();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.handle_packet(&kf.borrow(), now).unwrap();
        let targets = state.get_decode_targets();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].rate, DataRate::from_kbps(500));
        assert_eq!(targets[0].chain_index, 0);
        assert_eq!(
            targets[0].resolution,
            Resolution {
                width: 640,
                height: 360
            }
        );
    }

    // === Chain integrity ===

    /// Establishes the chain-break structure with DT0 active and no pending switch.
    fn state_with_chain_break_structure() -> (ScalableVideoState, Instant) {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        let kf = make_keyframe_packet_3dt(1, 0, make_3dt_chain_break_structure());
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state.dispatch_packet(&kf.borrow(), ext, now);

        assert_eq!(
            state.receivers.get(DEMUX_A).unwrap().active_decode_target,
            Some(0)
        );
        assert!(!state.needs_keyframe());

        (state, now)
    }

    #[test]
    fn test_chain_broken_downshifts_immediately_to_intact_target() {
        let (mut state, now) = state_with_chain_break_structure();

        // Arm a switch to DT2. Frame 5 uses template 1, which is a switch point for DT2 but
        // gives its chain frame delta 1 -- and frame 4 never arrives. DT1's chain stays
        // intact, so the receiver must land on DT1 on this very packet rather than waiting
        // for another switch point.
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(2))
            .unwrap();
        let frame5 = make_packet(2, 5, 1, true, true);
        let ext = state.handle_packet(&frame5.borrow(), now).unwrap();
        state.dispatch_packet(&frame5.borrow(), ext, now);

        let receiver = state.receivers.get(DEMUX_A).unwrap();
        assert_eq!(receiver.active_decode_target, Some(1));
        assert_eq!(receiver.switch_decode_target, None);
        assert!(!state.needs_keyframe());
    }

    #[test]
    fn test_chain_broken_with_no_intact_target_suppresses_and_requests_keyframe() {
        let (mut state, now) = state_with_chain_break_structure();

        // Arm a switch to DT1. Frame 5 uses template 2, where every chain has frame delta 1,
        // so once the switch commits nothing is left intact at any target.
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(1))
            .unwrap();
        let frame5 = make_packet(2, 5, 2, true, true);
        let ext = state.handle_packet(&frame5.borrow(), now).unwrap();
        let forwarded = state.dispatch_packet(&frame5.borrow(), ext, now);

        // Forwarding is suppressed and the sender is asked for a keyframe on this same
        // packet, rather than the receiver being pinned to a broken chain.
        assert!(forwarded.is_empty());
        assert!(state.needs_keyframe());

        let receiver = state.receivers.get(DEMUX_A).unwrap();
        assert_eq!(receiver.active_decode_target, None);
        assert_eq!(receiver.switch_decode_target, None);
        assert_eq!(
            receiver.active_decode_target_bitmask,
            ActiveDecodeTargetsBitmask::Uninitialized
        );
    }

    /// When the highest-layer chain breaks but an intermediate layer chain is intact,
    /// the receiver downgrades to the intermediate layer rather than all the way to the
    /// base layer, so needs_keyframe is NOT set.
    #[test]
    fn test_downgrade_to_intermediate_layer() {
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, Instant::now());
        let now = Instant::now();

        // Keyframe establishes 3-DT structure. Arm the receiver for DT0 before
        // dispatching the keyframe so dispatching it completes the initial switch
        // (see note in test_dispatch_packet_required_dti_forwarded).
        let kf = make_keyframe_packet_3dt(1, 0, make_3dt_chain_structure());
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state.dispatch_packet(&kf.borrow(), ext, now);
        assert!(!state.needs_keyframe());

        // Schedule a switch to DT2.
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(2))
            .unwrap();

        // Template-0 has DTI[2]=Switch; dispatching it completes the switch to DT2.
        let trigger = make_packet(2, 1, 0, true, true);
        let ext = state.handle_packet(&trigger.borrow(), now).unwrap();
        state.dispatch_packet(&trigger.borrow(), ext, now);

        // Frame 5 uses template 1, which has chain delta=1 for DT2 → references frame 4
        // (never received, so incomplete). DT1 chain delta=0 → always intact.
        // try_downgrade selects DT1, not DT0, so is_switching_to(BASE_LAYER) is false.
        let frame5 = make_packet(3, 5, 1, true, true);
        let ext = state.handle_packet(&frame5.borrow(), now).unwrap();
        state.dispatch_packet(&frame5.borrow(), ext, now);

        assert!(!state.needs_keyframe());
    }

    // === NotPresent DTI ===

    #[test]
    fn test_not_present_dti_drops_packet_and_offsets_seqnum() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        // Keyframe (template 1, Switch for both DTs) establishes a 2-DT structure.
        let kf = make_keyframe_packet_2dt(1, 0, make_2dt_structure());
        let ext = state.handle_packet(&kf.borrow(), now).unwrap();

        // Receiver targets DT1; template 0 has DT1=NotPresent. Dispatching the keyframe
        // itself completes the initial switch to DT1 (see note in
        // test_dispatch_packet_required_dti_forwarded) and forwards it.
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(1))
            .unwrap();
        let fwd = state.dispatch_packet(&kf.borrow(), ext, now);
        assert_eq!(fwd.len(), 1);
        let seqnum_after_switch = fwd[0].1.seqnum();

        // Template 0 (DT1=NotPresent): packet must be dropped and seqnum_offset incremented.
        let not_present_pkt = make_packet(2, 1, 0, true, true);
        let ext = state.handle_packet(&not_present_pkt.borrow(), now).unwrap();
        let fwd = state.dispatch_packet(&not_present_pkt.borrow(), ext, now);
        assert!(fwd.is_empty(), "packet with NotPresent DTI must be dropped");

        // Next forwarded packet accounts for the skipped seqnum.
        let next_pkt = make_packet(3, 2, 1, true, true);
        let ext = state.handle_packet(&next_pkt.borrow(), now).unwrap();
        let fwd = state.dispatch_packet(&next_pkt.borrow(), ext, now);
        assert_eq!(fwd.len(), 1);
        assert_eq!(fwd[0].1.seqnum(), seqnum_after_switch + 1);
    }

    // === Dependency-structure update suppresses forwarding ===

    #[test]
    fn test_new_structure_suppresses_forwarding_until_target_reset() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        // First keyframe; arm the receiver and dispatch it to complete the initial
        // switch (see note in test_dispatch_packet_required_dti_forwarded).
        let kf1 = make_keyframe_packet(1, 0, make_l1t1_structure_switch(), Some(make_vla(500)));
        let ext = state.handle_packet(&kf1.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        state.dispatch_packet(&kf1.borrow(), ext, now);

        // A subsequent non-keyframe packet should be forwarded normally.
        let p1 = make_delta_packet(2, 1);
        let ext = state.handle_packet(&p1.borrow(), now).unwrap();
        let fwd = state.dispatch_packet(&p1.borrow(), ext, now);
        assert_eq!(
            fwd.len(),
            1,
            "packet should be forwarded before structure change"
        );

        // Second keyframe with different VLA: decode targets change → needs_allocation=true → suppress_forwarding.
        let kf2 = make_keyframe_packet(3, 2, make_l1t1_structure_switch(), Some(make_vla(1000)));
        let ext = state.handle_packet(&kf2.borrow(), now).unwrap();
        assert!(ext.needs_allocation);
        let fwd = state.dispatch_packet(&kf2.borrow(), ext, now);
        assert!(
            fwd.is_empty(),
            "forwarding should be suppressed after new structure"
        );

        // Re-arm and verify forwarding resumes once a fresh keyframe arrives. A plain
        // delta packet can't complete this re-activation (see note in
        // test_dispatch_packet_required_dti_forwarded), so a real keyframe is used as
        // the resuming trigger, arming the receiver after `handle_packet` so the
        // re-suppression it causes doesn't clobber the freshly-armed switch target.
        let kf3 = make_keyframe_packet(4, 3, make_l1t1_structure_switch(), Some(make_vla(1000)));
        let ext = state.handle_packet(&kf3.borrow(), now).unwrap();
        state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        let fwd = state.dispatch_packet(&kf3.borrow(), ext, now);
        assert_eq!(
            fwd.len(),
            1,
            "forwarding should resume after re-arming with a keyframe"
        );
    }

    // === API smoke tests ===

    #[test]
    fn test_get_template_dependency_structure_none_before_keyframe() {
        let state = ScalableVideoState::default();
        assert!(state.get_template_dependency_structure().is_none());
    }

    #[test]
    fn test_get_template_dependency_structure_some_after_keyframe() {
        let mut state = ScalableVideoState::default();
        let kf = make_keyframe_packet(1, 0, make_l1t1_structure(), Some(make_vla(500)));
        state.handle_packet(&kf.borrow(), Instant::now()).unwrap();
        assert!(state.get_template_dependency_structure().is_some());
    }

    // === ScalableVideoSender::update_vla ===

    #[test]
    fn test_update_vla_empty_list_is_noop() {
        let mut sender = ScalableVideoSender::default();
        let mut packet = make_delta_packet(1, 0);
        packet.video_layers_allocation = Some(vec![]);

        assert!(!sender.update_vla(&packet.borrow()));
        assert_eq!(
            sender.video_layer_allocation,
            RtpStreamAllocation::default()
        );
    }

    #[test]
    fn test_update_vla_first_update_returns_true_and_stores_it() {
        let mut sender = ScalableVideoSender::default();
        let mut packet = make_delta_packet(1, 0);
        packet.video_layers_allocation = Some(make_vla(500));

        assert!(sender.update_vla(&packet.borrow()));
        assert_eq!(sender.video_layer_allocation, make_vla(500)[0]);
    }

    #[test]
    fn test_update_vla_repeated_identical_update_returns_false() {
        let mut sender = ScalableVideoSender::default();
        let mut packet = make_delta_packet(1, 0);
        packet.video_layers_allocation = Some(make_vla(500));

        assert!(sender.update_vla(&packet.borrow()));
        assert!(!sender.update_vla(&packet.borrow()));
    }

    #[test]
    fn test_update_vla_changed_update_returns_true() {
        let mut sender = ScalableVideoSender::default();
        let mut packet = make_delta_packet(1, 0);
        packet.video_layers_allocation = Some(make_vla(500));
        assert!(sender.update_vla(&packet.borrow()));

        packet.video_layers_allocation = Some(make_vla(1000));
        assert!(sender.update_vla(&packet.borrow()));
        assert_eq!(sender.video_layer_allocation, make_vla(1000)[0]);
    }

    // === ScalableVideoSender::vla_differs_significantly ===

    fn make_spatial_layer(rates_kbps: &[u64]) -> SpatialLayer {
        SpatialLayer {
            temporal_layer_rates: rates_kbps.iter().map(|&k| DataRate::from_kbps(k)).collect(),
            size: None,
        }
    }

    #[test]
    fn test_vla_differs_significantly_spatial_layer_count_change() {
        let one: RtpStreamAllocation = vec![make_spatial_layer(&[1000])];
        let two: RtpStreamAllocation =
            vec![make_spatial_layer(&[300]), make_spatial_layer(&[1000])];
        assert!(ScalableVideoSender::vla_differs_significantly(&one, &two));
        assert!(ScalableVideoSender::vla_differs_significantly(&two, &one));
    }

    #[test]
    fn test_vla_differs_significantly_temporal_layer_count_change() {
        let one_tl: RtpStreamAllocation = vec![make_spatial_layer(&[1000])];
        let three_tl: RtpStreamAllocation = vec![make_spatial_layer(&[540, 703, 1000])];
        assert!(ScalableVideoSender::vla_differs_significantly(
            &one_tl, &three_tl
        ));
    }

    #[test]
    fn test_vla_differs_significantly_identical() {
        let vla: RtpStreamAllocation = vec![make_spatial_layer(&[540, 703, 1000])];
        assert!(!ScalableVideoSender::vla_differs_significantly(
            &vla,
            &vla.clone()
        ));
    }

    #[test]
    fn test_vla_differs_significantly_change_below_threshold() {
        // 1000 kbps base; 9% = 90 kbps; an 89 kbps increase is below the threshold.
        let old: RtpStreamAllocation = vec![make_spatial_layer(&[1000])];
        let new: RtpStreamAllocation = vec![make_spatial_layer(&[1089])];
        assert!(!ScalableVideoSender::vla_differs_significantly(&old, &new));
    }

    #[test]
    fn test_vla_differs_significantly_change_at_threshold() {
        // Exactly 9%: abs_diff * 100 == old_bps * 9, not strictly greater → suppressed.
        let old: RtpStreamAllocation = vec![make_spatial_layer(&[1000])];
        let new: RtpStreamAllocation = vec![make_spatial_layer(&[1090])];
        assert!(!ScalableVideoSender::vla_differs_significantly(&old, &new));
    }

    #[test]
    fn test_vla_differs_significantly_increase_above_threshold() {
        // 91 kbps on 1000 kbps base = 9.1%.
        let old: RtpStreamAllocation = vec![make_spatial_layer(&[1000])];
        let new: RtpStreamAllocation = vec![make_spatial_layer(&[1091])];
        assert!(ScalableVideoSender::vla_differs_significantly(&old, &new));
    }

    #[test]
    fn test_vla_differs_significantly_decrease_above_threshold() {
        // abs_diff is symmetric; a drop of 91 kbps from 1000 kbps also fires.
        let old: RtpStreamAllocation = vec![make_spatial_layer(&[1000])];
        let new: RtpStreamAllocation = vec![make_spatial_layer(&[909])];
        assert!(ScalableVideoSender::vla_differs_significantly(&old, &new));
    }

    #[test]
    fn test_vla_differs_significantly_old_zero_new_nonzero() {
        let old: RtpStreamAllocation = vec![make_spatial_layer(&[0, 0, 0])];
        let new: RtpStreamAllocation = vec![make_spatial_layer(&[0, 0, 1000])];
        assert!(ScalableVideoSender::vla_differs_significantly(&old, &new));
    }

    #[test]
    fn test_vla_differs_significantly_old_zero_new_zero() {
        let vla: RtpStreamAllocation = vec![make_spatial_layer(&[0, 0, 0])];
        assert!(!ScalableVideoSender::vla_differs_significantly(
            &vla,
            &vla.clone()
        ));
    }

    #[test]
    fn test_vla_differs_significantly_multi_spatial_only_top_layer_changes() {
        // Three spatial layers with L3T3 cumulative rates (54% / 70.3% / 100%).
        // S0 and S1 are stable; S2 total increases by 9.1% (1091 vs 1000 kbps).
        let old: RtpStreamAllocation = vec![
            make_spatial_layer(&[162, 211, 300]),
            make_spatial_layer(&[297, 386, 549]),
            make_spatial_layer(&[540, 703, 1000]),
        ];
        let new: RtpStreamAllocation = vec![
            make_spatial_layer(&[162, 211, 300]),
            make_spatial_layer(&[297, 386, 549]),
            make_spatial_layer(&[589, 767, 1091]),
        ];
        assert!(ScalableVideoSender::vla_differs_significantly(&old, &new));
    }

    // === NotPresent DTI drop bookkeeping (isolated from switch evaluation) ===

    #[test]
    fn test_not_present_dti_increments_seqnum_offset_for_active_receiver() {
        let now = Instant::now();
        let mut state = ScalableVideoState::default();
        state.add_receiver(DEMUX_A, now);

        // Keyframe establishes a 2-DT structure.
        let kf = make_keyframe_packet_2dt(1, 0, make_2dt_structure());
        state.handle_packet(&kf.borrow(), now).unwrap();

        // Directly activate DT1 on the receiver, bypassing the switch-pending flow
        // (switch_decode_target stays `None`), so this test isolates just the
        // NotPresent-drop bookkeeping added to `dispatch_packet`.
        {
            let receiver = state.receivers.0.get_mut(&DEMUX_A).unwrap();
            receiver.active_decode_target = Some(1);
            receiver.active_decode_target_bitmask = ActiveDecodeTargetsBitmask::Available {
                bitmask: 0b11,
                size: 2,
            };
        }

        // Template 0 (DT1 = NotPresent): packet must be dropped and seqnum_offset incremented.
        let dropped_pkt = make_packet(2, 1, 0, true, true);
        let ext = state.handle_packet(&dropped_pkt.borrow(), now).unwrap();
        let fwd = state.dispatch_packet(&dropped_pkt.borrow(), ext, now);
        assert!(fwd.is_empty(), "packet with NotPresent DTI must be dropped");

        // Next forwarded packet's seqnum must account for the skipped one.
        let next_pkt = make_packet(3, 2, 1, true, true);
        let ext = state.handle_packet(&next_pkt.borrow(), now).unwrap();
        let fwd = state.dispatch_packet(&next_pkt.borrow(), ext, now);
        assert_eq!(fwd.len(), 1);
        assert_eq!(fwd[0].1.seqnum(), next_pkt.seqnum() - 1);
    }

    // === Incoming rate limiting ===

    fn make_packet_with_payload(
        seqnum: u64,
        frame_number: u16,
        payload_size: usize,
    ) -> Packet<Vec<u8>> {
        let descriptor = DependencyDescriptor {
            mandatory_fields: MandatoryDescriptorFields {
                start_of_frame: true,
                end_of_frame: true,
                frame_dependency_template_id: 0,
                frame_number,
            },
            extended_fields: None,
        };
        let payload = vec![0u8; payload_size];
        Packet::with_dependency_descriptor(
            VP8_PAYLOAD_TYPE,
            seqnum,
            0,
            0x12345678,
            descriptor,
            &payload,
        )
    }

    // 2 MB in 500 ms ≈ 32 Mbps, over the 30 Mbps limit.
    const OVER_LIMIT_BYTES: usize = 2_000_000;

    // First packet always passes: CheckedDataRateTracker only rejects when history
    // is non-empty AND the previously-computed rate exceeds the limit.
    #[test]
    fn test_update_incoming_rate_first_packet_always_accepted() {
        let mut state = ScalableVideoState::default();
        let large = make_packet_with_payload(1, 0, OVER_LIMIT_BYTES);
        assert!(
            state
                .update_incoming_rate(&large.borrow(), Instant::now())
                .is_ok()
        );
    }

    // rate is None until update() sees >= MIN_DURATION (500 ms) of history, so the
    // rejection gate never fires before then.
    #[test]
    fn test_update_incoming_rate_rate_none_before_min_duration_accepts_packets() {
        let mut state = ScalableVideoState::default();
        let now = Instant::now();
        let large = make_packet_with_payload(1, 0, OVER_LIMIT_BYTES);
        state.update_incoming_rate(&large.borrow(), now).unwrap();
        // 499 ms < MIN_DURATION: update() yields None, so no rejection can happen.
        state.tick(now + Duration::from_millis(499));
        let pkt = make_delta_packet(2, 1);
        assert!(
            state
                .update_incoming_rate(&pkt.borrow(), now + Duration::from_millis(499))
                .is_ok()
        );
    }

    // Packets at well under 30 Mbps are never rejected.
    #[test]
    fn test_update_incoming_rate_accepts_when_rate_under_limit() {
        let mut state = ScalableVideoState::default();
        let now = Instant::now();
        let small = make_delta_packet(1, 0); // empty payload, tiny packet
        state.update_incoming_rate(&small.borrow(), now).unwrap();
        state.tick(now + Duration::from_millis(500));
        assert!(
            state
                .update_incoming_rate(
                    &make_delta_packet(2, 1).borrow(),
                    now + Duration::from_millis(501)
                )
                .is_ok()
        );
    }

    // 2 MB in 500 ms ≈ 32 Mbps > 30 Mbps → rejected.
    #[test]
    fn test_update_incoming_rate_rejects_when_rate_exceeds_limit() {
        let mut state = ScalableVideoState::default();
        let now = Instant::now();
        let large = make_packet_with_payload(1, 0, OVER_LIMIT_BYTES);
        state.update_incoming_rate(&large.borrow(), now).unwrap();
        state.tick(now + Duration::from_millis(500)); // rate ≈ 32 Mbps
        assert!(matches!(
            state.update_incoming_rate(
                &make_delta_packet(2, 1).borrow(),
                now + Duration::from_millis(501)
            ),
            Err(IncomingVideoLimitExceeded)
        ));
    }

    // Bytes from rejected packets are not pushed into the tracker. After 20 rejected
    // attempts, the tracked rate still reflects only the one originally-accepted packet.
    // At 600 ms the window gives 2 MB / 600 ms ≈ 26.7 Mbps < 30 Mbps → accepted.
    // If rejected bytes had counted (20 × 2 MB), the rate at 600 ms would be ≈ 560
    // Mbps and the packet would remain rejected.
    #[test]
    fn test_update_incoming_rate_rejected_bytes_not_counted() {
        let mut state = ScalableVideoState::default();
        let now = Instant::now();
        let large = make_packet_with_payload(1, 0, OVER_LIMIT_BYTES);
        state.update_incoming_rate(&large.borrow(), now).unwrap();
        state.tick(now + Duration::from_millis(500));
        for i in 0..20u64 {
            let rejected = make_packet_with_payload(2 + i, 1, OVER_LIMIT_BYTES);
            assert!(
                state
                    .update_incoming_rate(&rejected.borrow(), now + Duration::from_millis(501 + i))
                    .is_err()
            );
        }
        // Rate is still based on the single accepted 2 MB packet. At t=600 ms the
        // window is 600 ms, giving 2MB/0.6s ≈ 26.7 Mbps < limit.
        state.tick(now + Duration::from_millis(600));
        assert!(
            state
                .update_incoming_rate(
                    &make_delta_packet(100, 2).borrow(),
                    now + Duration::from_millis(601)
                )
                .is_ok()
        );
    }

    // After the rate exceeds the limit, advancing time causes the window to widen
    // and the measured rate to fall below 30 Mbps, restoring acceptance.
    #[test]
    fn test_update_incoming_rate_recovers_after_time_advance() {
        let mut state = ScalableVideoState::default();
        let now = Instant::now();
        let large = make_packet_with_payload(1, 0, OVER_LIMIT_BYTES);
        state.update_incoming_rate(&large.borrow(), now).unwrap();
        state.tick(now + Duration::from_millis(500)); // rate ≈ 32 Mbps → over limit
        assert!(
            state
                .update_incoming_rate(
                    &make_delta_packet(2, 1).borrow(),
                    now + Duration::from_millis(501)
                )
                .is_err()
        );
        state.tick(now + Duration::from_millis(600)); // rate ≈ 26.7 Mbps → under limit
        assert!(
            state
                .update_incoming_rate(
                    &make_delta_packet(2, 1).borrow(),
                    now + Duration::from_millis(601)
                )
                .is_ok()
        );
    }

    // === DecodeTargetInfoList PartialEq (derived) ===

    fn make_decode_target_info(rate_kbps: u64, chain_index: usize) -> DecodeTargetInfo {
        DecodeTargetInfo {
            rate: DataRate::from_kbps(rate_kbps),
            resolution: Resolution {
                width: 640,
                height: 360,
            },
            chain_index,
        }
    }

    #[test]
    fn test_decode_target_info_list_partial_eq() {
        let a: DecodeTargetInfoList = smallvec![make_decode_target_info(500, 0)].into();
        let b: DecodeTargetInfoList = smallvec![make_decode_target_info(500, 0)].into();
        let c: DecodeTargetInfoList = smallvec![make_decode_target_info(1000, 0)].into();

        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    // === Outgoing frame number rewriting ===

    /// The frame number jump a receiver sees after a gap is shrunk.
    const MAX_JUMP: u16 = super::MAX_FRAME_NUMBER_JUMP as u16;

    /// Drives a `ScalableVideoState` packet by packet and reads back the frame numbers the
    /// receivers get.
    struct FrameNumberFixture {
        state: ScalableVideoState,
        now: Instant,
        seqnum: u64,
    }

    impl FrameNumberFixture {
        fn new(receivers: &[DemuxId]) -> Self {
            let now = Instant::now();
            let mut state = ScalableVideoState::default();
            for receiver in receivers {
                state.add_receiver(*receiver, now);
            }
            Self {
                state,
                now,
                seqnum: 0,
            }
        }

        fn next_seqnum(&mut self) -> u64 {
            self.seqnum += 1;
            self.seqnum
        }

        /// Hands `packet` to the sender and returns the frame number each receiver got.
        fn send(&mut self, packet: Packet<Vec<u8>>) -> Vec<(DemuxId, u16)> {
            let ext = self
                .state
                .handle_packet(&packet.borrow(), self.now)
                .unwrap();
            self.dispatch(packet, ext)
        }

        /// Hands the keyframe `packet` to the sender, (re)arms the given decode targets and
        /// returns the frame number each receiver got.
        fn send_keyframe(
            &mut self,
            packet: Packet<Vec<u8>>,
            targets: &[(DemuxId, usize)],
        ) -> Vec<(DemuxId, u16)> {
            let ext = self
                .state
                .handle_packet(&packet.borrow(), self.now)
                .unwrap();
            for (receiver, target) in targets {
                self.state
                    .set_decode_target_for_receiver(*receiver, Some(*target))
                    .unwrap();
            }
            self.dispatch(packet, ext)
        }

        fn dispatch(
            &mut self,
            packet: Packet<Vec<u8>>,
            ext: super::ExtendedPacketInfo,
        ) -> Vec<(DemuxId, u16)> {
            self.state
                .dispatch_packet(&packet.borrow(), ext, self.now)
                .iter()
                .map(|(receiver, packet)| (*receiver, outgoing_frame_number(packet)))
                .collect()
        }

        fn l1t1_keyframe(&mut self, frame_number: u16) -> Packet<Vec<u8>> {
            make_keyframe_packet(
                self.next_seqnum(),
                frame_number,
                make_l1t1_structure_switch(),
                Some(make_vla(500)),
            )
        }

        /// Sends the L1T1 delta frames `from..=to` and returns the frame numbers `receiver` got.
        fn send_deltas(&mut self, from: u16, to: u16, receiver: DemuxId) -> Vec<u16> {
            (from..=to)
                .filter_map(|frame_number| {
                    let delta = make_delta_packet(self.next_seqnum(), frame_number);
                    frame_number_sent_to(&self.send(delta), receiver)
                })
                .collect()
        }

        /// Moves the sender on from `from` to `to` (exclusive) with template 0 delta frames,
        /// in steps small enough for the sender to expand the 16-bit frame numbers forwards,
        /// and for a receiver that gets every step not to be renumbered.
        fn skip(&mut self, from: u16, to: u16) -> Vec<(DemuxId, u16)> {
            const STEP: u16 = MAX_JUMP;
            let mut forwarded = vec![];
            let mut frame_number = from;
            while to.wrapping_sub(frame_number) > STEP {
                frame_number = frame_number.wrapping_add(STEP);
                let delta = make_delta_packet(self.next_seqnum(), frame_number);
                forwarded.extend(self.send(delta));
            }
            forwarded
        }

        fn pause(&mut self, receiver: DemuxId) {
            self.state
                .set_decode_target_for_receiver(receiver, None)
                .unwrap();
        }
    }

    /// Reads the frame number from the dependency descriptor of a forwarded packet. Forwarded
    /// packets don't keep the parsed descriptor, so this walks the two-byte header extensions
    /// written by `rewrite_with_dependency_descriptor`.
    fn outgoing_frame_number(packet: &Packet<Vec<u8>>) -> u16 {
        const DEPENDENCY_DESCRIPTOR_EXT_ID: u8 = 6;
        let serialized = packet.serialized();
        let extensions_len = 4 * u16::from_be_bytes([serialized[14], serialized[15]]) as usize;
        let extensions = &serialized[16..16 + extensions_len];
        let mut i = 0;
        while i < extensions.len() {
            let id = extensions[i];
            if id == 0 {
                // Padding.
                i += 1;
                continue;
            }
            let len = extensions[i + 1] as usize;
            let data = &extensions[i + 2..i + 2 + len];
            if id == DEPENDENCY_DESCRIPTOR_EXT_ID {
                // The first byte holds the start/end flags and the template ID.
                return u16::from_be_bytes([data[1], data[2]]);
            }
            i += 2 + len;
        }
        panic!("forwarded packet has no dependency descriptor");
    }

    fn frame_number_sent_to(forwarded: &[(DemuxId, u16)], receiver: DemuxId) -> Option<u16> {
        forwarded
            .iter()
            .find(|(demux_id, _)| *demux_id == receiver)
            .map(|(_, frame_number)| *frame_number)
    }

    /// Forwards frames 0..=10 to `DEMUX_A`, pauses it while the sender moves on by `gap`
    /// frames, then resumes it on a keyframe followed by one delta frame. Returns the frame
    /// numbers the receiver got for those last two frames.
    fn frame_numbers_after_pause(gap: u16) -> (u16, u16) {
        let mut fixture = FrameNumberFixture::new(&[DEMUX_A]);
        let kf = fixture.l1t1_keyframe(0);
        fixture.send_keyframe(kf, &[(DEMUX_A, 0)]);
        assert_eq!(
            fixture.send_deltas(1, 10, DEMUX_A),
            (1..=10).collect::<Vec<_>>()
        );

        fixture.pause(DEMUX_A);
        let resume_at = 10u16.wrapping_add(gap);
        assert!(fixture.skip(10, resume_at).is_empty());

        let kf = fixture.l1t1_keyframe(resume_at);
        let kf_sent = frame_number_sent_to(&fixture.send_keyframe(kf, &[(DEMUX_A, 0)]), DEMUX_A)
            .expect("keyframe forwarded");
        let delta_sent = fixture
            .send_deltas(
                resume_at.wrapping_add(1),
                resume_at.wrapping_add(1),
                DEMUX_A,
            )
            .first()
            .copied()
            .expect("delta frame forwarded");
        (kf_sent, delta_sent)
    }

    #[test]
    fn test_frame_numbers_unchanged_without_gap() {
        let mut fixture = FrameNumberFixture::new(&[DEMUX_A]);
        let kf = fixture.l1t1_keyframe(100);
        let sent = fixture.send_keyframe(kf, &[(DEMUX_A, 0)]);
        assert_eq!(frame_number_sent_to(&sent, DEMUX_A), Some(100));
        assert_eq!(fixture.send_deltas(101, 102, DEMUX_A), vec![101, 102]);
    }

    /// A receiver that joins after the sender has passed `MAX_FRAME_NUMBER_JUMP` gets
    /// the sender's frame numbers unchanged. Regression test: measuring the gap against the
    /// outgoing frame number made the second keyframe of such a sender underflow the frame
    /// number subtraction.
    #[test]
    fn test_first_frame_number_above_max_jump_is_not_renumbered() {
        let mut fixture = FrameNumberFixture::new(&[DEMUX_A]);
        let kf = fixture.l1t1_keyframe(0x9000);
        let sent = fixture.send_keyframe(kf, &[(DEMUX_A, 0)]);
        assert_eq!(frame_number_sent_to(&sent, DEMUX_A), Some(0x9000));
        assert_eq!(
            fixture.send_deltas(0x9001, 0x9002, DEMUX_A),
            vec![0x9001, 0x9002]
        );

        let kf = fixture.l1t1_keyframe(0x9000 + 300);
        let sent = fixture.send_keyframe(kf, &[(DEMUX_A, 0)]);
        assert_eq!(frame_number_sent_to(&sent, DEMUX_A), Some(0x9000 + 300));
        assert_eq!(
            fixture.send_deltas(0x9000 + 301, 0x9000 + 301, DEMUX_A),
            vec![0x9000 + 301]
        );
    }

    #[test]
    fn test_gap_after_pause_is_reduced_to_max_jump() {
        assert_eq!(
            frame_numbers_after_pause(0x9000),
            (10 + MAX_JUMP, 10 + MAX_JUMP + 1)
        );
    }

    #[test]
    fn test_gap_of_exactly_max_jump_is_not_reduced() {
        assert_eq!(
            frame_numbers_after_pause(MAX_JUMP),
            (10 + MAX_JUMP, 10 + MAX_JUMP + 1)
        );
    }

    #[test]
    fn test_gap_just_above_max_jump_is_reduced() {
        assert_eq!(
            frame_numbers_after_pause(MAX_JUMP + 1),
            (10 + MAX_JUMP, 10 + MAX_JUMP + 1)
        );
    }

    /// A gap just below half the frame number space is shrunk too, so that the receiver
    /// doesn't unwrap the frame number backwards if it lost the last frames before the gap.
    #[test]
    fn test_gap_just_below_wraparound_is_reduced() {
        assert_eq!(
            frame_numbers_after_pause(0x7fff),
            (10 + MAX_JUMP, 10 + MAX_JUMP + 1)
        );
    }

    #[test]
    fn test_repeated_gaps_accumulate_offset() {
        let mut fixture = FrameNumberFixture::new(&[DEMUX_A]);
        let kf = fixture.l1t1_keyframe(0);
        fixture.send_keyframe(kf, &[(DEMUX_A, 0)]);
        assert_eq!(
            fixture.send_deltas(1, 10, DEMUX_A),
            (1..=10).collect::<Vec<_>>()
        );

        // First gap: resume at 0x900a.
        fixture.pause(DEMUX_A);
        fixture.skip(10, 0x900a);
        let kf = fixture.l1t1_keyframe(0x900a);
        let sent = fixture.send_keyframe(kf, &[(DEMUX_A, 0)]);
        assert_eq!(frame_number_sent_to(&sent, DEMUX_A), Some(10 + MAX_JUMP));
        assert_eq!(
            fixture.send_deltas(0x900b, 0x9014, DEMUX_A),
            (10 + MAX_JUMP + 1..=10 + MAX_JUMP + 10).collect::<Vec<_>>()
        );

        // Second gap: the incoming 16-bit frame number wraps around on the way.
        fixture.pause(DEMUX_A);
        let resume_at = 0x9014u16.wrapping_add(0x9000);
        fixture.skip(0x9014, resume_at);
        let kf = fixture.l1t1_keyframe(resume_at);
        let sent = fixture.send_keyframe(kf, &[(DEMUX_A, 0)]);
        assert_eq!(
            frame_number_sent_to(&sent, DEMUX_A),
            Some(20 + 2 * MAX_JUMP)
        );
        assert_eq!(
            fixture.send_deltas(resume_at + 1, resume_at + 1, DEMUX_A),
            vec![20 + 2 * MAX_JUMP + 1]
        );
    }

    /// Re-arming a receiver after a long pause doesn't resume forwarding on a delta frame. The
    /// receiver requests a keyframe and resumes on it, with the gap shrunk.
    #[test]
    fn test_resume_after_long_pause_waits_for_keyframe() {
        let mut fixture = FrameNumberFixture::new(&[DEMUX_A]);
        let kf = fixture.l1t1_keyframe(0);
        fixture.send_keyframe(kf, &[(DEMUX_A, 0)]);
        assert_eq!(
            fixture.send_deltas(1, 10, DEMUX_A),
            (1..=10).collect::<Vec<_>>()
        );

        fixture.pause(DEMUX_A);
        let resume_at = 10 + 0x9000;
        assert!(fixture.skip(10, resume_at).is_empty());
        assert!(!fixture.state.needs_keyframe());

        fixture
            .state
            .set_decode_target_for_receiver(DEMUX_A, Some(0))
            .unwrap();
        assert!(
            fixture
                .send_deltas(resume_at, resume_at + 5, DEMUX_A)
                .is_empty()
        );
        assert!(fixture.state.needs_keyframe());

        let kf = fixture.l1t1_keyframe(resume_at + 6);
        let sent = fixture.send(kf);
        assert_eq!(frame_number_sent_to(&sent, DEMUX_A), Some(10 + MAX_JUMP));
        assert_eq!(
            fixture.send_deltas(resume_at + 7, resume_at + 7, DEMUX_A),
            vec![10 + MAX_JUMP + 1]
        );
    }

    /// Sets up `DEMUX_A` on DT1 of the 2-DT structure and forwards frames 0..=10 to it, then
    /// moves the sender on by 0x9000 frames with template 0 frames, which are not present in
    /// DT1. The receiver keeps its decode target throughout. Returns the fixture and the
    /// frame number the sender is at.
    fn fixture_with_gap_on_active_dt1() -> (FrameNumberFixture, u16) {
        let mut fixture = FrameNumberFixture::new(&[DEMUX_A]);
        let kf = make_keyframe_packet_2dt(fixture.next_seqnum(), 0, make_2dt_structure());
        let sent = fixture.send_keyframe(kf, &[(DEMUX_A, 1)]);
        assert_eq!(frame_number_sent_to(&sent, DEMUX_A), Some(0));
        for frame_number in 1..=10 {
            let packet = make_packet(fixture.next_seqnum(), frame_number, 1, true, true);
            let sent = fixture.send(packet);
            assert_eq!(frame_number_sent_to(&sent, DEMUX_A), Some(frame_number));
        }

        let resume_at = 10 + 0x9000;
        assert!(fixture.skip(10, resume_at).is_empty());
        assert_eq!(
            fixture.state.get_decode_target_for_receiver(DEMUX_A),
            Some(1)
        );
        (fixture, resume_at)
    }

    #[test]
    fn test_gap_ending_on_delta_frame_with_active_target() {
        let (mut fixture, resume_at) = fixture_with_gap_on_active_dt1();
        let packet = make_packet(fixture.next_seqnum(), resume_at, 1, true, true);
        let sent = fixture.send(packet);
        assert_eq!(frame_number_sent_to(&sent, DEMUX_A), Some(10 + MAX_JUMP));
    }

    /// The packet carrying the start of the frame arrives last, so the frame number must not
    /// depend on which packet of the frame is forwarded first.
    #[test]
    fn test_reordered_packets_after_gap_share_frame_number() {
        let (mut fixture, resume_at) = fixture_with_gap_on_active_dt1();
        let start_seqnum = fixture.next_seqnum();
        let end_seqnum = fixture.next_seqnum();
        let end = fixture.send(make_packet(end_seqnum, resume_at, 1, false, true));
        let start = fixture.send(make_packet(start_seqnum, resume_at, 1, true, false));
        assert_eq!(frame_number_sent_to(&end, DEMUX_A), Some(10 + MAX_JUMP));
        assert_eq!(frame_number_sent_to(&start, DEMUX_A), Some(10 + MAX_JUMP));
    }

    #[test]
    fn test_frame_offset_is_per_receiver() {
        let mut fixture = FrameNumberFixture::new(&[DEMUX_A, DEMUX_B]);
        let kf = fixture.l1t1_keyframe(0);
        fixture.send_keyframe(kf, &[(DEMUX_A, 0), (DEMUX_B, 0)]);
        assert_eq!(
            fixture.send_deltas(1, 10, DEMUX_B),
            (1..=10).collect::<Vec<_>>()
        );

        // B is paused across the gap while A keeps receiving.
        fixture.pause(DEMUX_B);
        let resume_at = 10 + 0x9000;
        let skipped = fixture.skip(10, resume_at);
        assert!(frame_number_sent_to(&skipped, DEMUX_B).is_none());
        assert_eq!(skipped, vec![(DEMUX_A, 10 + MAX_JUMP)]);

        let kf = fixture.l1t1_keyframe(resume_at);
        let sent = fixture.send_keyframe(kf, &[(DEMUX_A, 0), (DEMUX_B, 0)]);
        assert_eq!(frame_number_sent_to(&sent, DEMUX_A), Some(resume_at));
        assert_eq!(frame_number_sent_to(&sent, DEMUX_B), Some(10 + MAX_JUMP));
    }

    /// `dispatch_packet` never hands `rewrite_packet` a frame older than the last one sent, so
    /// this sets up that state directly. The packet must be rejected without touching the
    /// offset rather than underflowing the gap computation.
    #[test]
    fn test_rewrite_rejects_frame_older_than_last_sent() {
        let mut receiver = super::ScalableVideoReceiver::new(DEMUX_A, 0, Instant::now());
        receiver.last_sent_frame_number = Some(10);
        receiver.frame_offset = 3;

        let packet = make_delta_packet(1, 5);
        assert!(matches!(
            receiver.rewrite_packet(&packet.borrow(), 5, true),
            Err(InconsistentState)
        ));
        assert_eq!(receiver.frame_offset, 3);
        assert_eq!(receiver.last_sent_frame_number, Some(10));
    }
}

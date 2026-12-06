use super::protocol::{BridgeFrame, FramePriority};
use super::{
    CLIENT_REPLY_SEND_TIMEOUT, CONN_BYTE_BUDGET_BYTES, CREDIT_REFILL_THRESHOLD, CTRL_CHANNEL_CAP,
    DATA_CHANNEL_CAP, INITIAL_CREDIT_WINDOW,
};
use ctf_core::error::{CtfError, CtfResult};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct CreditReceiverState {
    initial_window: u32,
    refill_threshold: u32,
    available_window: u32,
    consumed_since_refill: u32,
}

impl Default for CreditReceiverState {
    fn default() -> Self {
        Self::new()
    }
}

impl CreditReceiverState {
    pub const fn new() -> Self {
        Self {
            initial_window: INITIAL_CREDIT_WINDOW,
            refill_threshold: CREDIT_REFILL_THRESHOLD,
            available_window: INITIAL_CREDIT_WINDOW,
            consumed_since_refill: 0,
        }
    }

    pub const fn with_window(initial_window: u32, refill_threshold: u32) -> Self {
        Self {
            initial_window,
            refill_threshold,
            available_window: initial_window,
            consumed_since_refill: 0,
        }
    }

    pub const fn available_window(&self) -> u32 {
        self.available_window
    }

    pub const fn consumed_pending(&self) -> u32 {
        self.consumed_since_refill
    }

    pub fn on_receive(&mut self, bytes: u32) -> CtfResult<()> {
        if bytes > self.available_window {
            return Err(CtfError::network(
                format!(
                    "bridge flow-control violation: received {bytes} bytes with only {} window",
                    self.available_window
                ),
                None,
                false,
            ));
        }
        self.available_window = self.available_window.saturating_sub(bytes);
        Ok(())
    }

    pub fn on_consume(&mut self, bytes: u32) -> Option<u32> {
        let max_outstanding = self.initial_window.saturating_sub(self.available_window);
        let bounded = bytes.min(max_outstanding.saturating_sub(self.consumed_since_refill));
        self.consumed_since_refill = self.consumed_since_refill.saturating_add(bounded);
        if self.consumed_since_refill >= self.refill_threshold {
            let increment = self.consumed_since_refill;
            self.consumed_since_refill = 0;
            self.available_window = self
                .available_window
                .saturating_add(increment)
                .min(self.initial_window);
            return Some(increment);
        }
        None
    }
}

#[derive(Debug)]
pub struct PriorityMuxScheduler {
    max_queued_frames: usize,
    control: VecDeque<BridgeFrame>,
    interactive: VecDeque<BridgeFrame>,
    bulk: VecDeque<BridgeFrame>,
}

impl PriorityMuxScheduler {
    pub fn new(max_queued_frames: usize) -> Self {
        Self {
            max_queued_frames: max_queued_frames.max(1),
            control: VecDeque::new(),
            interactive: VecDeque::new(),
            bulk: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.control.len() + self.interactive.len() + self.bulk.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn has_capacity(&self) -> bool {
        self.len() < self.max_queued_frames
    }

    pub fn enqueue(&mut self, frame: BridgeFrame) -> CtfResult<()> {
        if self.len() >= self.max_queued_frames {
            return Err(CtfError::network(
                "bridge priority scheduler queue full",
                None,
                true,
            ));
        }
        if frame.kind.is_control() || frame.priority == FramePriority::Control {
            self.control.push_back(frame);
        } else if frame.priority == FramePriority::Interactive {
            let has_pending_bulk_for_stream = frame.stream_id != 0
                && self.bulk.iter().any(|f| f.stream_id == frame.stream_id);
            if has_pending_bulk_for_stream {
                self.bulk.push_back(frame);
            } else {
                self.interactive.push_back(frame);
            }
        } else {
            self.bulk.push_back(frame);
        }
        Ok(())
    }

    pub fn next_frame(&mut self) -> Option<BridgeFrame> {
        self.control
            .pop_front()
            .or_else(|| self.interactive.pop_front())
            .or_else(|| self.bulk.pop_front())
    }

    pub fn clear_stream(&mut self, stream_id: u32) {
        self.interactive.retain(|f| f.stream_id != stream_id);
        self.bulk.retain(|f| f.stream_id != stream_id);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamInsertError {
    Duplicate,
    PerConnLimitReached,
}

#[derive(Default)]
pub(super) struct ClientStreamMap {
    client_to_daemon: HashMap<u32, u32>,
    daemon_to_client: HashMap<u32, u32>,
}

impl ClientStreamMap {
    pub(super) fn try_insert(
        &mut self,
        client_sid: u32,
        daemon_sid: u32,
        max_streams: usize,
    ) -> Result<(), StreamInsertError> {
        if self.client_to_daemon.contains_key(&client_sid) {
            return Err(StreamInsertError::Duplicate);
        }
        if self.client_to_daemon.len() >= max_streams {
            return Err(StreamInsertError::PerConnLimitReached);
        }
        self.client_to_daemon.insert(client_sid, daemon_sid);
        self.daemon_to_client.insert(daemon_sid, client_sid);
        Ok(())
    }

    pub(super) fn lookup_daemon(&self, client_sid: u32) -> Option<u32> {
        self.client_to_daemon.get(&client_sid).copied()
    }

    pub(super) fn remove_by_daemon(&mut self, daemon_sid: u32) -> Option<u32> {
        let client_sid = self.daemon_to_client.remove(&daemon_sid)?;
        self.client_to_daemon.remove(&client_sid);
        Some(client_sid)
    }

    pub(super) fn remove_by_client(&mut self, client_sid: u32) -> Option<u32> {
        let daemon_sid = self.client_to_daemon.remove(&client_sid)?;
        self.daemon_to_client.remove(&daemon_sid);
        Some(daemon_sid)
    }

    pub(super) fn drain_daemon_ids(&mut self) -> Vec<u32> {
        self.client_to_daemon.clear();
        self.daemon_to_client.drain().map(|(dsid, _)| dsid).collect()
    }
}

pub(super) struct BudgetedFrame {
    pub(super) frame: BridgeFrame,
    pub(super) _permit: Option<OwnedSemaphorePermit>,
}

pub(super) struct BudgetedMuxScheduler {
    max_queued_frames: usize,
    control: VecDeque<BudgetedFrame>,
    interactive: VecDeque<BudgetedFrame>,
    bulk: VecDeque<BudgetedFrame>,
}

impl BudgetedMuxScheduler {
    pub(super) fn new(max_queued_frames: usize) -> Self {
        Self {
            max_queued_frames: max_queued_frames.max(1),
            control: VecDeque::new(),
            interactive: VecDeque::new(),
            bulk: VecDeque::new(),
        }
    }

    fn len(&self) -> usize {
        self.control.len() + self.interactive.len() + self.bulk.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn has_capacity(&self) -> bool {
        self.len() < self.max_queued_frames
    }

    pub(super) fn enqueue(&mut self, item: BudgetedFrame) {
        if item.frame.kind.is_control() || item.frame.priority == FramePriority::Control {
            self.control.push_back(item);
        } else if item.frame.priority == FramePriority::Interactive {
            let has_pending_bulk_for_stream = item.frame.stream_id != 0
                && self
                    .bulk
                    .iter()
                    .any(|f| f.frame.stream_id == item.frame.stream_id);
            if has_pending_bulk_for_stream {
                self.bulk.push_back(item);
            } else {
                self.interactive.push_back(item);
            }
        } else {
            self.bulk.push_back(item);
        }
    }

    pub(super) fn next_frame(&mut self) -> Option<BudgetedFrame> {
        self.control
            .pop_front()
            .or_else(|| self.interactive.pop_front())
            .or_else(|| self.bulk.pop_front())
    }
}

#[derive(Clone)]
pub(super) struct ConnSender {
    ctrl_tx: mpsc::Sender<BridgeFrame>,
    data_tx: mpsc::Sender<BudgetedFrame>,
    byte_budget: Arc<Semaphore>,
}

pub(super) struct ConnReceiver {
    pub(super) ctrl_rx: mpsc::Receiver<BridgeFrame>,
    pub(super) data_rx: mpsc::Receiver<BudgetedFrame>,
}

pub(super) fn conn_channel() -> (ConnSender, ConnReceiver) {
    let (ctrl_tx, ctrl_rx) = mpsc::channel(CTRL_CHANNEL_CAP);
    let (data_tx, data_rx) = mpsc::channel(DATA_CHANNEL_CAP);
    let byte_budget = Arc::new(Semaphore::new(CONN_BYTE_BUDGET_BYTES));
    (
        ConnSender {
            ctrl_tx,
            data_tx,
            byte_budget,
        },
        ConnReceiver { ctrl_rx, data_rx },
    )
}

impl ConnSender {
    pub(super) fn try_send_control(&self, frame: BridgeFrame) -> bool {
        self.ctrl_tx.try_send(frame).is_ok()
    }

    pub(super) async fn send_cancellable(
        &self,
        frame: BridgeFrame,
        cancel: &CancellationToken,
    ) -> bool {
        if frame.kind.is_control() || frame.priority == FramePriority::Control {
            return match self.ctrl_tx.try_send(frame) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Closed(_)) => false,
                Err(mpsc::error::TrySendError::Full(unsent)) => {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => false,
                        res = tokio::time::timeout(CLIENT_REPLY_SEND_TIMEOUT, self.ctrl_tx.send(unsent)) => {
                            matches!(res, Ok(Ok(())))
                        }
                    }
                }
            };
        }

        let cost = u32::try_from(frame.payload.len().min(CONN_BYTE_BUDGET_BYTES))
            .unwrap_or(CONN_BYTE_BUDGET_BYTES as u32);
        let permit = if cost == 0 {
            None
        } else {
            match Arc::clone(&self.byte_budget).try_acquire_many_owned(cost) {
                Ok(p) => Some(p),
                Err(_) => {
                    let acquired = tokio::select! {
                        biased;
                        () = cancel.cancelled() => None,
                        res = tokio::time::timeout(
                            CLIENT_REPLY_SEND_TIMEOUT,
                            Arc::clone(&self.byte_budget).acquire_many_owned(cost),
                        ) => res.ok().and_then(Result::ok),
                    };
                    match acquired {
                        Some(p) => Some(p),
                        None => return false,
                    }
                }
            }
        };

        let budgeted = BudgetedFrame {
            frame,
            _permit: permit,
        };
        match self.data_tx.try_send(budgeted) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Closed(_)) => false,
            Err(mpsc::error::TrySendError::Full(unsent)) => {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => false,
                    res = tokio::time::timeout(CLIENT_REPLY_SEND_TIMEOUT, self.data_tx.send(unsent)) => {
                        matches!(res, Ok(Ok(())))
                    }
                }
            }
        }
    }
}

pub(super) fn drain_conn_rx_into(rx: &mut ConnReceiver, scheduler: &mut BudgetedMuxScheduler) {
    while scheduler.has_capacity() {
        if let Ok(ctrl) = rx.ctrl_rx.try_recv() {
            scheduler.enqueue(BudgetedFrame {
                frame: ctrl,
                _permit: None,
            });
        } else if let Ok(data) = rx.data_rx.try_recv() {
            scheduler.enqueue(data);
        } else {
            break;
        }
    }
}

//! Borrowed compiled-in adapter for the host-backed forwarding transition.
use crate::transactional::{AckPolicy, AirtimeObservation, ProtocolError, TransactionalRouter};
use mesh_forwarding_api::{
    host::{HostTransaction, StagedEffect, StepError, TransactionalForwarding},
    native::{Error as HostError, NativeHost, NativeWorkspace},
    Context, Event,
};

pub type Error = StepError<ProtocolError, HostError>;

pub struct NativeShim<'a, const N: usize, const V: usize, const E: usize> {
    router: &'a TransactionalRouter,
    host: &'a mut NativeHost<N, V, E>,
    workspace: &'a mut NativeWorkspace<N, V, E>,
}
impl<'a, const N: usize, const V: usize, const E: usize> NativeShim<'a, N, V, E> {
    pub fn new(
        router: &'a TransactionalRouter,
        host: &'a mut NativeHost<N, V, E>,
        workspace: &'a mut NativeWorkspace<N, V, E>,
    ) -> Self {
        Self {
            router,
            host,
            workspace,
        }
    }
    pub fn step(&mut self, context: &Context, event: Event<'_>) -> Result<(), Error> {
        if let Event::Reset = event {
            return self
                .host
                .reset_with_effect(StagedEffect::CancelTimer { token: 1 })
                .map_err(StepError::Host);
        }
        let mut txn = self.host.begin(self.workspace);
        if let Err(error) = self.router.step(context, event, &mut txn) {
            txn.abort();
            return Err(error);
        }
        txn.commit().map_err(StepError::Host)
    }
    pub fn submit_with_delay(
        &mut self,
        context: &Context,
        frame: &[u8],
        delay_ms: u32,
    ) -> Result<(), Error> {
        let mut txn = self.host.begin(self.workspace);
        if let Err(error) = self
            .router
            .submit_with_delay(context, frame, delay_ms, &mut txn)
        {
            txn.abort();
            return Err(error);
        }
        txn.commit().map_err(StepError::Host)
    }

    /// `decoded` is channel-decoded plaintext provided by the host.
    pub fn receive_decoded(
        &mut self,
        context: &Context,
        frame: &[u8],
        decoded: &[u8],
        ack_policy: AckPolicy,
    ) -> Result<(), Error> {
        let mut txn = self.host.begin(self.workspace);
        if let Err(error) = self
            .router
            .receive_decoded(context, frame, decoded, ack_policy, &mut txn)
        {
            txn.abort();
            return Err(error);
        }
        txn.commit().map_err(StepError::Host)
    }
    pub fn receive_radio(
        &mut self,
        context: &Context,
        frame: &[u8],
        relay_delay_ms: u32,
    ) -> Result<(), Error> {
        let mut txn = self.host.begin(self.workspace);
        if let Err(error) = self
            .router
            .receive_radio(context, frame, relay_delay_ms, &mut txn)
        {
            txn.abort();
            return Err(error);
        }
        txn.commit().map_err(StepError::Host)
    }
    pub fn receive_decoded_radio(
        &mut self,
        context: &Context,
        frame: &[u8],
        decoded: &[u8],
        ack_policy: AckPolicy,
        relay_delay_ms: u32,
    ) -> Result<(), Error> {
        let mut txn = self.host.begin(self.workspace);
        if let Err(error) = self.router.receive_decoded_radio(
            context,
            frame,
            decoded,
            ack_policy,
            relay_delay_ms,
            &mut txn,
        ) {
            txn.abort();
            return Err(error);
        }
        txn.commit().map_err(StepError::Host)
    }
    pub fn observe_airtime(
        &mut self,
        context: &Context,
        observation: AirtimeObservation,
    ) -> Result<(), Error> {
        let mut txn = self.host.begin(self.workspace);
        if let Err(error) = self.router.observe_airtime(context, observation, &mut txn) {
            txn.abort();
            return Err(error);
        }
        txn.commit().map_err(StepError::Host)
    }
}

//! RF participants excluded from the application workload.
use super::{RadioAdmission, SimProtocolAgent};
use meshanthrope_core::agent::{
    AgentStats, NodeAgent, NodeInput, NodeOutput, OutputSink, TxId, TxTelemetry,
};

pub struct WorkloadPassive {
    pub agent: Box<dyn SimProtocolAgent>,
    pub silent: bool,
}

struct PassiveSink<'a> {
    out: &'a mut dyn OutputSink,
    silent: bool,
}

impl OutputSink for PassiveSink<'_> {
    fn push(&mut self, output: NodeOutput) -> bool {
        match output {
            NodeOutput::AppDeliver { .. } | NodeOutput::RecordDeliver { .. } => true,
            NodeOutput::RadioTx { .. } if self.silent => false,
            _ => self.out.push(output),
        }
    }
}

impl NodeAgent for WorkloadPassive {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        if !matches!(input, NodeInput::AppTx { .. } | NodeInput::RecordTx { .. }) {
            self.agent.step(
                input,
                &mut PassiveSink {
                    out,
                    silent: self.silent,
                },
            );
        }
    }

    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        self.agent.last_tx_telemetry()
    }

    fn telemetry_stats(&self) -> AgentStats {
        self.agent.telemetry_stats()
    }
}

impl SimProtocolAgent for WorkloadPassive {
    fn participates_in_workload(&self) -> bool {
        false
    }

    fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.agent.bootstrap(
            now_ms,
            &mut PassiveSink {
                out,
                silent: self.silent,
            },
        );
    }

    fn channel_utilization(&mut self, percent: u8) {
        self.agent.channel_utilization(percent);
    }

    fn radio_admission(
        &mut self,
        now_ms: u64,
        tx: TxId,
        result: RadioAdmission,
        out: &mut dyn OutputSink,
    ) {
        self.agent.radio_admission(
            now_ms,
            tx,
            result,
            &mut PassiveSink {
                out,
                silent: self.silent,
            },
        );
    }
}

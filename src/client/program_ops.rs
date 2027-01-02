//! What TIA Portal shows of a program and its CPU beyond tags: texts, folders, cycle time,
//! memory, snapshots, traces and watched blocks.

use super::*;
use crate::cpu_usage::{self, CommunicationLimits, CycleTime, MemoryUsage};
use crate::network::{self, NetworkParameters};
use crate::program_structure::{self, ProgramStructure};
use crate::pvalue::{PValue, datatype};
use crate::snapshot::{self, DataBlockSnapshot};
use crate::text_library::{self, AlarmClass, ConfiguredAlarm, TextLists};
use crate::trace::{self, BlockWatchResult, StoredTrace, Trace, TraceJob};

/// "Object not found" and "service not allowed" of the OMS, as [`service_result`] gives them.
const NOT_FOUND: i16 = -12;
const NOT_ALLOWED: i16 = -107;

/// A return value's service code when the OMS gave it, `None` for another source.
fn service_result(value: u64) -> Option<i16> {
    ((value >> 32) & 0xff == 0).then_some(value as u16 as i16)
}

fn check(reply: &[u8], what: &'static str) -> Result<()> {
    match message::return_value(reply)? {
        0 => Ok(()),
        value => Err(Error::ReturnValue { what, value }),
    }
}

/// A return value of `what` as an [`Error::ReturnValue`], any other failure as it is.
fn named(what: &'static str) -> impl Fn(crate::DecodeError) -> Error {
    move |e| match e {
        crate::DecodeError::Remote(value) => Error::ReturnValue { what, value },
        other => Error::Decode(other),
    }
}

fn explained(error: Error, explanation: String) -> Error {
    Error::Explained {
        error: Box::new(error),
        explanation,
    }
}

/// The value of a Bool variable.
fn boolean(value: bool) -> [u8; 3] {
    [0, datatype::BOOL, value.into()]
}

impl Client {
    /// [`Client::explore`]; `None` when `optional` and the PLC has no such object.
    fn explore_if_found(
        &mut self,
        explore_id: u32,
        attributes: &[u32],
        optional: bool,
    ) -> Result<Option<Vec<Vec<Item>>>> {
        match self.explore(explore_id, attributes) {
            Err(Error::ReturnValue { value, .. })
                if optional && service_result(value) == Some(NOT_FOUND) =>
            {
                Ok(None)
            }
            other => other.map(Some),
        }
    }

    /// Writes an encoded value to one attribute of an object.
    fn set_variable(
        &mut self,
        object: u32,
        attribute: u32,
        value: &[u8],
        what: &'static str,
    ) -> Result<()> {
        let payload = message::set_variable_payload(object, attribute, value);
        check(&self.request(function::SET_VARIABLE, &payload, 4)?, what)
    }
}

/// Text lists, languages and the texts of alarms.
impl Client {
    /// The Windows LCIDs of the project languages that the PLC holds texts in.
    pub fn languages(&mut self) -> Result<Vec<u32>> {
        self.retry_read(|this| {
            let trees = this.explore(
                text_library::NATIVE_THE_TEXT_CONTAINER_RID,
                &[text_library::TEXT_CONTAINER_LANGUAGES],
            )?;
            Ok(text_library::parse_languages(&trees)?)
        })
    }

    /// The text lists of the program and of the system diagnostics in the given languages
    /// (every project language when `None`), and those of no language.
    pub fn text_lists(&mut self, languages: Option<&[u32]>) -> Result<TextLists> {
        self.retry_read(|this| {
            let asked = match languages {
                Some(languages) => languages.to_vec(),
                None => this.languages()?,
            };
            let mut lists = TextLists::empty(asked.clone());
            let mut done = BTreeSet::new();
            for language in std::iter::once(0).chain(asked) {
                if !done.insert(language) {
                    continue;
                }
                let id = text_library::TEXT_LISTS_BASE.wrapping_add(language);
                let optional = languages.is_none() || language == 0;
                if let Some(trees) = this.explore_if_found(id, &[], optional)? {
                    let read = text_library::parse_text_lists(&trees, language)?;
                    lists.lists.extend(read);
                }
            }
            if let Some(trees) = this.explore_if_found(
                text_library::SYSTEM_DIAGNOSTICS_RID,
                &[text_library::TEXT_LIST_NAMES],
                true,
            )? {
                lists.add_names(text_library::parse_text_list_names(&trees)?);
            }
            Ok(lists)
        })
    }

    /// Every alarm the PLC can raise with its texts, in the given languages (every project
    /// language when `None`), also those that never came.
    pub fn alarm_texts(&mut self, languages: Option<&[u32]>) -> Result<Vec<ConfiguredAlarm>> {
        self.retry_read(|this| {
            let asked = match languages {
                Some(languages) => languages.to_vec(),
                None => this.languages()?,
            };
            let mut alarms = Vec::new();
            for language in asked {
                let id = text_library::ALARM_TEXTS_BASE.wrapping_add(language);
                if let Some(trees) = this.explore_if_found(id, &[], languages.is_none())? {
                    alarms.extend(text_library::parse_alarm_texts(&trees, language)?);
                }
            }
            Ok(alarms)
        })
    }

    /// The alarm classes: the two that every project has and those the blocks of the PLC use.
    pub fn alarm_classes(&mut self) -> Result<Vec<AlarmClass>> {
        self.retry_read(|this| {
            let trees = this.explore(
                ids::THE_PLC_PROGRAM,
                &[text_library::BLOCK_ALARM_DESCRIPTION],
            )?;
            Ok(text_library::parse_alarm_classes(&trees)?)
        })
    }

    /// [`Client::read_alarms`] that also fills in the texts of text lists, which
    /// [`Client::text_lists`] reads. Without them such a token stays in the text. An alarm
    /// whose texts hold for every language then has them in each language of `lists`.
    pub fn read_alarms_with(
        &mut self,
        languages: Option<&[u32]>,
        lists: Option<&TextLists>,
    ) -> Result<Vec<crate::alarm::Alarm>> {
        let reply = self.request(function::EXPLORE, &crate::alarm::alarm_explore_payload(), 5)?;
        Ok(crate::alarm::alarms_from_explore_with(
            &reply, languages, lists,
        )?)
    }
}

/// The folders of the program and the use of the CPU.
impl Client {
    /// The blocks, data types and tag tables of the program in the folders of the TIA
    /// project.
    pub fn program_structure(&mut self) -> Result<ProgramStructure> {
        self.retry_read(|this| {
            let trees = this.explore(
                program_structure::ES_INFO_RID,
                &[program_structure::CONSTANTS_GLOBAL_SYMBOLICS],
            )?;
            Ok(program_structure::parse_program_structure(&trees)?)
        })
    }

    fn read_variables(
        &mut self,
        payload: &[u8],
        count: usize,
        what: &'static str,
    ) -> Result<Vec<Option<i128>>> {
        let reply = self.request(function::GET_MULTI_VARIABLES, payload, 4)?;
        match cpu_usage::variables_from_reply(&reply, count)? {
            (value, values) if value != 0 && values.iter().all(Option::is_none) => {
                Err(Error::ReturnValue { what, value })
            }
            (_, values) => Ok(values),
        }
    }

    /// The CPU's name in the TIA project, such as `PLC_1`; `None` when the PLC does not send one.
    pub fn station_name(&mut self) -> Result<Option<String>> {
        self.retry_read(|this| {
            let trees = this.explore(network::STATION_RID, &[network::STATION_NAME_ATTRIBUTE])?;
            Ok(network::parse_station_name(&trees)?)
        })
    }

    /// The IP address, subnet mask, router and PROFINET device name of the interface X1.
    pub fn network_parameters(&mut self) -> Result<NetworkParameters> {
        self.retry_read(|this| {
            let asked = [network::NETWORK_PARAMETERS_ATTRIBUTE];
            let trees = this.explore(network::NETWORK_PARAMETERS_RID, &asked)?;
            Ok(network::parse_network_parameters(&trees)?)
        })
    }

    /// The cycle times that TIA Portal's "Online & diagnostics" shows.
    pub fn cycle_time(&mut self) -> Result<CycleTime> {
        self.retry_read(|this| {
            let payload = cpu_usage::variables_read_payload(
                device::device_ids::NATIVE_THE_CPU_EXEC_UNIT_RID,
                &cpu_usage::CYCLE_TIME_VARIABLES,
                this.qualifier_form(),
            );
            let count = cpu_usage::CYCLE_TIME_VARIABLES.len();
            let values = this.read_variables(&payload, count, "read of the cycle time")?;
            Ok(CycleTime::from_values(&values))
        })
    }

    /// The memories that TIA Portal's "Online & diagnostics" shows.
    pub fn memory_usage(&mut self) -> Result<MemoryUsage> {
        self.retry_read(|this| {
            let form = this.qualifier_form();
            let payload = cpu_usage::variables_read_payload(
                device::device_ids::NATIVE_THE_CPU_COMMON_RID,
                &cpu_usage::MEMORY_VARIABLES,
                form,
            );
            let count = cpu_usage::MEMORY_VARIABLES.len();
            let values = this.read_variables(&payload, count, "read of the memory usage")?;
            let payload = cpu_usage::variables_read_payload(
                cpu_usage::NATIVE_THE_CARD_READER_WRITER_RID,
                &cpu_usage::MEMORY_CARD_VARIABLES,
                form,
            );
            // A PLC without a card reader object refuses this read.
            let reply = this.request(function::GET_MULTI_VARIABLES, &payload, 4)?;
            let (_, card) = cpu_usage::variables_from_reply(&reply, 2)?;
            Ok(MemoryUsage::from_values(&values, &card))
        })
    }

    /// How many tags a request may hold, and how many subscriptions the CPU has in all and
    /// free.
    pub fn communication_limits(&mut self) -> Result<CommunicationLimits> {
        self.retry_read(|this| {
            let payload = cpu_usage::limits_read_payload(this.qualifier_form());
            let what = "read of the communication limits";
            let values = this.read_variables(&payload, cpu_usage::LIMIT_COUNT, what)?;
            Ok(CommunicationLimits::from_values(&values))
        })
    }
}

/// Snapshots of data blocks.
impl Client {
    fn block_value(&mut self, number: u16, address: &[u32], expected: u8) -> Result<PValue> {
        let object = ids::DB_ACCESS_AREA_BASE | u32::from(number);
        let payload = message::get_var_substreamed_path(object, address);
        let reply = self.request(function::GET_VAR_SUBSTREAMED, &payload, 4)?;
        snapshot::value_from_reply(&reply, expected)
            .map_err(named("read of the values of a data block"))
    }

    fn block_layout(&mut self, number: u16) -> Result<(u32, u64)> {
        let values = ids::DB_VALUE_ACTUAL;
        let type_info = self.block_value(number, &[values, snapshot::TYPE_INFO], datatype::RID)?;
        let stamp = self.block_value(number, &[values, snapshot::LAYOUT_STAMP], datatype::ULINT)?;
        match (type_info, stamp) {
            (PValue::Rid(type_info), PValue::ULInt(stamp)) => Ok((type_info, stamp)),
            _ => Err(Error::Protocol("malformed data block layout".into())),
        }
    }

    fn block_values(&mut self, number: u16, values: u32) -> Result<DataBlockSnapshot> {
        if number == 0 {
            return Err(Error::Argument("a data block number is 1 to 65535".into()));
        }
        self.retry_read(|this| {
            let (type_info_rid, layout_stamp) = this.block_layout(number)?;
            let mut parts = [Vec::new(), Vec::new(), Vec::new()];
            for (part, (id, _)) in parts.iter_mut().zip(snapshot::PARTS) {
                *part = this
                    .block_value(number, &[values, id], datatype::BLOB)?
                    .raw_bytes();
            }
            let [classic, retain, volatile] = parts;
            Ok(DataBlockSnapshot {
                number,
                type_info_rid,
                layout_stamp,
                classic,
                retain,
                volatile,
            })
        })
    }

    /// Reads every value of a data block at once.
    pub fn take_snapshot(&mut self, number: u16) -> Result<DataBlockSnapshot> {
        self.block_values(number, ids::DB_VALUE_ACTUAL)
    }

    /// Writes the start values the PLC holds for a data block to its actual values. It
    /// overwrites every value of the block, as [`Client::load_snapshot`] does, and needs the
    /// same session.
    pub fn reset_to_start_values(&mut self, number: u16) -> Result<()> {
        let start_values = self.block_values(number, snapshot::DB_VALUE_INITIAL)?;
        self.load_snapshot(&start_values)
    }

    /// Writes a snapshot back to its data block, over every value the block holds.
    ///
    /// It needs a session with [`ConnectOptions::session_role`] 1. A CPU 1511-1 PN FW V2.9.9
    /// and a CPU 1512SP F-1 PN FW V4.1.6 accept it so; a CPU 1211C FW V4.7 refuses it with
    /// that role too. Nothing is written when the block no longer has the layout of the
    /// snapshot, or when a part does not fit in one request of `max_request_bytes`: loading
    /// such a block has not been captured. The parts are written one after another, so a
    /// failure can leave some of them written; the error says which.
    pub fn load_snapshot(&mut self, snapshot: &DataBlockSnapshot) -> Result<()> {
        let number = snapshot.number;
        if number == 0 {
            return Err(Error::Argument("a data block number is 1 to 65535".into()));
        }
        // A SessionKey session seals each frame with a 33-byte digest.
        let overhead = self.frame_overhead() + if self.session_key.is_some() { 33 } else { 0 };
        let mut writes = Vec::new();
        for (data, (id, name)) in snapshot.parts().into_iter().zip(snapshot::PARTS) {
            let mut value = vec![0, datatype::BLOB, 0];
            crate::pvalue::put_bytes(&mut value, data);
            let payload = message::set_var_substreamed_path(
                ids::DB_ACCESS_AREA_BASE | u32::from(number),
                &[ids::DB_VALUE_ACTUAL, id],
                &value,
            );
            let (size, limit) = (payload.len() + overhead, self.max_request_bytes);
            if limit > 0 && size > limit {
                let message = format!(
                    "the {} bytes of {name} values of DB{number} need a {size}-byte request, over \
                     max_request_bytes={limit}; loading a block this large is not supported",
                    data.len()
                );
                return Err(Error::Argument(message.into()));
            }
            writes.push((name, payload));
        }
        // TIA Portal brackets the writes with two writes of this variable of its session:
        // false before the first and Null after the last.
        let token = snapshot::SESSION_COLLABORATION_TOKEN;
        let start = "start of loading data block values";
        self.set_variable(self.session_id, token, &boolean(false), start)
            .map_err(|e| match e {
                Error::ReturnValue { value, .. } if service_result(value) == Some(NOT_ALLOWED) => {
                    explained(
                        e,
                        "nothing was written; loading needs a connection with session role 1, and \
                         a CPU 1211C FW V4.7 refuses it with that role too"
                            .into(),
                    )
                }
                e => e,
            })?;
        let mut attempted = Vec::new();
        let loaded = self.load_parts(snapshot, writes, &mut attempted);
        let end = match &loaded {
            Err(_) if !self.connected => Ok(()),
            _ => self.set_variable(
                self.session_id,
                token,
                &[0, datatype::NULL],
                "end of loading data block values, which were written",
            ),
        };
        match loaded {
            // The first error is the one that matters.
            Err(e) if !attempted.is_empty() => Err(explained(
                e,
                format!(
                    "the {} values of DB{number} may have been written",
                    attempted.join(" and ")
                ),
            )),
            Err(e) => Err(e),
            Ok(()) => end,
        }
    }

    fn load_parts(
        &mut self,
        snapshot: &DataBlockSnapshot,
        writes: Vec<(&'static str, Vec<u8>)>,
        attempted: &mut Vec<&'static str>,
    ) -> Result<()> {
        let number = snapshot.number;
        let mut same =
            self.block_layout(number)? == (snapshot.type_info_rid, snapshot.layout_stamp);
        for (data, (id, _)) in snapshot.parts().into_iter().zip(snapshot::PARTS) {
            let address = [ids::DB_VALUE_ACTUAL, id, snapshot::PART_SIZE];
            let size = self.block_value(number, &address, datatype::UDINT)?;
            same &= size.as_i128() == Some(data.len() as i128);
        }
        if !same {
            return Err(Error::Argument(
                format!(
                    "DB{number} in the PLC no longer has the layout of the snapshot; nothing was \
                     written"
                )
                .into(),
            ));
        }
        for (name, payload) in writes {
            attempted.push(name);
            let reply = self.request(function::SET_VAR_SUBSTREAMED, &payload, 4)?;
            check(&reply, "write of data block values")?;
        }
        Ok(())
    }
}

/// Trace jobs and watched blocks.
///
/// Experimental: only the reads of a PLC without trace jobs were tested on PLCs.
impl Client {
    /// The trace jobs in the PLC, those of TIA Portal too; `with_results` reads their
    /// recordings as well.
    pub fn traces(&mut self, with_results: bool) -> Result<Vec<Trace>> {
        self.retry_read(|this| {
            let attributes = match with_results {
                true => &trace::TRACE_ATTRIBUTES[..],
                false => &trace::TRACE_ATTRIBUTES[..10],
            };
            let trees = this.explore(trace::TIS_JOB_CONTAINER_RID, attributes)?;
            Ok(trace::parse_traces(&trees)?)
        })
    }

    /// The trace measurements saved on the PLC's memory card; none on a PLC that saves no
    /// measurements.
    pub fn stored_traces(&mut self, with_results: bool) -> Result<Vec<StoredTrace>> {
        self.retry_read(|this| {
            let attributes = match with_results {
                true => &trace::MEASUREMENT_ATTRIBUTES[..],
                false => &trace::MEASUREMENT_ATTRIBUTES[..8],
            };
            match this.explore_if_found(trace::MEASUREMENTS_RID, attributes, true)? {
                Some(trees) => Ok(trace::parse_stored_traces(&trees)?),
                None => Ok(Vec::new()),
            }
        })
    }

    /// Installs a trace job in the PLC and returns its object id. It was never run on a PLC.
    ///
    /// It changes the PLC: the job uses its memory and cycle time until
    /// [`Client::delete_trace`]. When the trigger came, [`Client::traces`] with its results
    /// has the recording; see [`Trace::completed`]. When enabling the job fails, the error
    /// has its id, for the job is in the PLC.
    pub fn create_trace(&mut self, job: &TraceJob) -> Result<u32> {
        let payload = job.payload().map_err(argument)?;
        let id = self.create_job_objects(&payload, 1, "creation of the trace")?[0];
        if !job.disabled {
            self.set_trace_enabled(id, true).map_err(|e| {
                let explanation =
                    format!("the trace job 0x{id:X} is in the PLC, and was not enabled");
                explained(e, explanation)
            })?;
        }
        Ok(id)
    }

    /// Has a trace job wait for its trigger, again if it already recorded, or stops it. It
    /// was never run on a PLC.
    pub fn set_trace_enabled(&mut self, trace_id: u32, enabled: bool) -> Result<()> {
        self.set_variable(
            trace_id,
            trace::JOB_ENABLED_CONFIGURED,
            &boolean(enabled),
            "enabling or disabling the trace",
        )
    }

    /// Removes a trace job and its recording from the PLC. Nothing is deleted when the PLC
    /// has no trace with that id. It was never run on a PLC.
    pub fn delete_trace(&mut self, trace_id: u32) -> Result<()> {
        if !self.traces(false)?.iter().any(|t| t.object_id == trace_id) {
            let message = format!("the PLC has no trace 0x{trace_id:X}");
            return Err(Error::Argument(message.into()));
        }
        self.delete_job_object(trace_id, "deletion of the trace")
    }

    /// Deletes a trace measurement from the PLC's memory card, as [`Client::delete_trace`]
    /// does a trace job.
    pub fn delete_stored_trace(&mut self, trace_id: u32) -> Result<()> {
        let stored = self.stored_traces(false)?;
        if !stored.iter().any(|t| t.object_id == trace_id) {
            let message = format!("the PLC has no trace measurement 0x{trace_id:X}");
            return Err(Error::Argument(message.into()));
        }
        self.delete_job_object(trace_id, "deletion of the trace measurement")
    }

    /// Has the PLC report the values inside a running block, as TIA Portal's block editor
    /// shows them online, and returns the id of the watch. It was never run on a PLC.
    ///
    /// It changes the PLC: watching takes cycle time until [`Client::delete_block_watch`] or
    /// the end of the connection. When the PLC refuses it, what was made before is removed
    /// again.
    pub fn create_block_watch(
        &mut self,
        name: &str,
        request: &[u8],
        trigger: &[u8],
    ) -> Result<u32> {
        let payload =
            trace::watch_job_payload(self.session_id, name, request, trigger).map_err(argument)?;
        if self.subscription_container_id == 0 {
            return Err(Error::Protocol(
                "the PLC did not provide a subscription container".into(),
            ));
        }
        let job = self.create_job_objects(&payload, 1, "creation of the block watch")?[0];
        let mut created = vec![job];
        let started = self.start_block_watch(job, name, &mut created);
        if started.is_err() {
            self.forget_block_watch(created[0]);
            for id in created {
                if self.connected {
                    // The first error is the one that matters.
                    let _ = self.delete_job_object(id, "removal of the block watch");
                }
            }
        }
        started
    }

    /// Subscribes to a watch job and starts it. `created` gets what was made, in the order to
    /// remove it.
    fn start_block_watch(&mut self, job: u32, name: &str, created: &mut Vec<u32>) -> Result<u32> {
        let payload = trace::watch_subscription_payload(
            self.subscription_container_id,
            self.session_id,
            job,
            name,
        );
        let ids = self.create_job_objects(&payload, 2, "subscription to the block watch")?;
        let (id, reference) = (ids[0], ids[1]);
        created.insert(0, id);
        self.block_watches.insert(id, (job, reference));
        let enabled = trace::JOB_ENABLED_CONFIGURED;
        self.set_variable(job, enabled, &boolean(true), "start of the block watch")?;
        self.add_block_watch_credit(reference)?;
        Ok(id)
    }

    fn add_block_watch_credit(&mut self, reference: u32) -> Result<()> {
        self.set_variable(
            reference,
            trace::WATCH_REFERENCE_ADD_CREDIT,
            &[0, datatype::USINT, 1],
            "request of a block watch report",
        )
    }

    fn forget_block_watch(&mut self, watch_id: u32) -> Option<(u32, u32)> {
        self.watch_frames
            .retain(|m| subscription::notification_subscription_id(m) != Some(watch_id));
        self.block_watches.remove(&watch_id)
    }

    /// Waits up to `timeout` for the PLC's next report on a block watch, and asks it for the
    /// one after. Data and alarm notifications met meanwhile stay queued.
    pub fn receive_block_watch_result(
        &mut self,
        watch_id: u32,
        timeout: Duration,
    ) -> Result<BlockWatchResult> {
        let deadline = Instant::now() + timeout;
        let Some(&(_, reference)) = self.block_watches.get(&watch_id) else {
            let message = format!("unknown block watch 0x{watch_id:X}");
            return Err(Error::Argument(message.into()));
        };
        let is_report =
            |m: &Vec<u8>| subscription::notification_subscription_id(m) == Some(watch_id);
        let message = loop {
            if let Some(at) = self.watch_frames.iter().position(is_report) {
                break self.watch_frames.remove(at).unwrap_or_default();
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let message = self.receive_notification(left)?;
            let Some(id) = subscription::notification_subscription_id(&message) else {
                continue;
            };
            if self.keep_watch_frame(id, &message) {
                continue;
            }
            if self.subscriptions.contains(id) {
                self.route(&message)?;
            } else if !self.retired_alarm_subscriptions.contains(&id) {
                self.keep_alarm_frame(message);
            }
        };
        let result = BlockWatchResult::from_notification(&parse_notification(&message)?);
        self.add_block_watch_credit(reference)?;
        Ok(result)
    }

    /// Queues a report of a block watch; `false` for any other notification.
    pub(super) fn keep_watch_frame(&mut self, subscription_id: u32, message: &[u8]) -> bool {
        let watched = self.block_watches.contains_key(&subscription_id);
        if watched {
            if self.watch_frames.len() == MAX_KEPT_FRAMES {
                self.watch_frames.pop_front();
            }
            self.watch_frames.push_back(message.to_vec());
        }
        watched
    }

    /// Stops a block watch and removes it from the PLC.
    pub fn delete_block_watch(&mut self, watch_id: u32) -> Result<()> {
        let Some((job, _)) = self.forget_block_watch(watch_id) else {
            let message = format!("unknown block watch 0x{watch_id:X}");
            return Err(Error::Argument(message.into()));
        };
        let what = "deletion of the subscription to the block watch";
        let subscription = self.delete_job_object(watch_id, what);
        if !self.connected {
            return subscription;
        }
        let job = self.delete_job_object(job, "deletion of the block watch");
        subscription.and(job)
    }

    /// Sends a CreateObject and returns the ids of the objects, at least `count`.
    fn create_job_objects(
        &mut self,
        payload: &[u8],
        count: usize,
        what: &'static str,
    ) -> Result<Vec<u32>> {
        let reply = self.request(function::CREATE_OBJECT, payload, payload.len() - 11)?;
        check(&reply, what)?;
        let (_, ids) = subscription::created_objects(&reply)?;
        if ids.len() < count {
            let message = format!(
                "{what}: the PLC returned {} of {count} object ids",
                ids.len()
            );
            return Err(Error::Protocol(message.into()));
        }
        Ok(ids)
    }

    fn delete_job_object(&mut self, id: u32, what: &'static str) -> Result<()> {
        let payload = subscription::delete_object_payload(id, self.qualifier_form());
        check(&self.request(function::DELETE_OBJECT, &payload, 4)?, what)
    }
}

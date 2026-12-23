mod error;
mod interactive;
mod mounts;
mod output;
mod resources;
mod serialization;
mod types;

use monty_types::{
    CompileOptions, DateTimeSource, OsPolicy, PrintWriter, ResourceTracker, SleepMode,
};
use resources::RunnerResource;
use rustler::{Encoder, Env, NifResult, ResourceArc, Term};

#[rustler::nif(schedule = "DirtyCpu")]
fn compile(
    code: String,
    script_name: String,
    input_names: Vec<String>,
    cwd: Option<String>,
) -> NifResult<ResourceArc<RunnerResource>> {
    let input_names_for_resource = input_names.clone();
    if let Some(dir) = cwd.as_deref() {
        if !dir.starts_with('/') || dir.contains('\0') {
            return Err(rustler::Error::Term(Box::new(
                "cwd must be an absolute path without NUL bytes",
            )));
        }
    }
    let mut runner =
        monty::MontyRun::new(code, &script_name, input_names, CompileOptions::default())
            .map_err(error::monty_exception_to_rustler_error)?
            .with_os_policy(os_policy());
    if let Some(dir) = cwd.as_deref() {
        runner.set_cwd(dir);
    }
    Ok(ResourceArc::new(RunnerResource::new(
        runner,
        input_names_for_resource,
    )))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn run<'a>(
    env: Env<'a>,
    runner: ResourceArc<RunnerResource>,
    inputs: Vec<(String, Term<'a>)>,
    limits: Term<'a>,
) -> NifResult<Term<'a>> {
    let mut runner_ref = runner.clone_runner();
    let monty_inputs = types::decode_inputs(env, inputs, runner.input_names())?;
    let resource_limits = types::decode_resource_limits(limits)?;
    let output_budget = output::OutputBudget::from_limits(&resource_limits);
    let tracker = ResourceTracker::new(resource_limits);
    let mut output = output_budget.collector();

    let result = runner_ref
        .run(monty_inputs, tracker, PrintWriter::Callback(&mut output))
        .map_err(error::monty_exception_to_rustler_error)?;

    let (output, _budget) = output.finish();
    let result_term = types::encode_monty_object(env, &result)?;
    let output_term = output.encode(env);
    Ok(rustler::types::tuple::make_tuple(
        env,
        &[result_term, output_term],
    ))
}

/// The host-facing policy for clocks and sleeps.
///
/// Clocks suspend to the host, as `date.today()` / `datetime.now()` always
/// have in ExMonty, so `:date_today`, `:datetime_now` and `:time` handlers
/// decide what "now" is and a sandbox without one cannot read the host clock.
/// Sleeps suspend to the host's `:sleep` / `:async_sleep` handler for the
/// same reason: a NIF must not block a scheduler on sandbox request.
fn os_policy() -> OsPolicy {
    OsPolicy {
        datetime: DateTimeSource::CallHost,
        sleep: SleepMode::CallHost,
        ..OsPolicy::default()
    }
}

rustler::init!("Elixir.ExMonty.Native");

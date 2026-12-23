defmodule ExMonty.FunctionCall do
  @moduledoc """
  Represents a paused external function call or dataclass method call during
  interactive Python execution.

  When Python code calls an external function (one declared in `external_functions`),
  execution pauses and this struct is returned with the call details under the
  `{:function_call, call, snapshot, output}` tag.

  When Python code calls a method on a dataclass instance, execution pauses and
  this struct is returned under the `{:method_call, call, snapshot, output}` tag.
  For method calls, `:object_id` identifies the receiver and `:args` holds only
  the call's own arguments. `ExMonty.Sandbox` puts the receiver back as the first
  argument for its handlers.

  ## Fields

    * `:name` - the function or method name as a string
    * `:args` - list of positional arguments
    * `:kwargs` - map of keyword arguments
    * `:call_id` - unique identifier for this call within the execution
    * `:object_id` - for a method call, the uuid string of the receiving
      instance (an `ExMonty.Dataclass`'s `:instance_id`); `nil` otherwise
  """

  @type t :: %__MODULE__{
          name: String.t(),
          args: list(),
          kwargs: map(),
          call_id: non_neg_integer(),
          object_id: String.t() | nil
        }

  defstruct [:name, :args, :kwargs, :call_id, :object_id]
end

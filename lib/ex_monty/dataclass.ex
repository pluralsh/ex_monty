defmodule ExMonty.Dataclass do
  @moduledoc """
  Represents a Python dataclass instance.

  ## Fields

    * `:name` - the dataclass type name
    * `:fields` - map of field name strings to values
    * `:field_names` - declaration-order field names (derived from `fields` keys when `nil`)
    * `:type_id` - uuid string of the class; instances sharing one share a
      class in the sandbox. When `nil` it is derived from `:name`.
    * `:instance_id` - uuid string identifying the instance, which method
      calls on it are routed by (`ExMonty.FunctionCall`'s `:object_id`).
      Generated when `nil`.
    * `:frozen` - kept for compatibility. Since monty v1.x a host dataclass is
      a proxy, and it isn't enforced in the sandbox; it is always `false` on
      instances surfaced from the sandbox.
  """

  @type t :: %__MODULE__{
          name: String.t(),
          fields: map(),
          field_names: [String.t()] | nil,
          type_id: String.t() | nil,
          instance_id: String.t() | nil,
          frozen: boolean()
        }

  defstruct [:name, :fields, :field_names, :type_id, :instance_id, frozen: false]
end

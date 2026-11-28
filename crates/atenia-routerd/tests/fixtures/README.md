# Provider fixtures

Recorded HTTP response bodies for the adapter tests (`tests/adapters.rs`).
They were **written by hand** from the providers' public API documentation,
not captured from a live provider: no API key was used, and none appears
here. IDs, token counts and text are illustrative; the structure (event
names, field names, the order of events, how tool-call arguments are split
across chunks) follows the documentation cited below, retrieved on
2026-11-28.

Each file is a `text/event-stream` body exactly as the adapter receives it.
The tests feed it to the adapter through a fake transport, in chunks of every
size from one byte up, so that events split anywhere still parse.

## OpenAI-compatible Chat Completions (`openai/`)

* API reference, `POST /v1/chat/completions` (request fields `stream`,
  `stream_options.include_usage`, `max_completion_tokens`, `tools`):
  <https://developers.openai.com/api/reference/resources/chat> (where
  <https://platform.openai.com/docs/api-reference/chat/create> redirects).
* Streaming events (`chat.completion.chunk`, `delta.content`,
  `delta.tool_calls[]` keyed by `index`, `finish_reason`, the final chunk with
  empty `choices` and `usage`, `data: [DONE]`):
  <https://developers.openai.com/api/reference/resources/chat/subresources/completions/streaming-events>.

| File | Shows |
|---|---|
| `text.sse` | A text answer in two deltas, `finish_reason: "stop"`, usage chunk, `[DONE]`. |
| `tool_call.sse` | One tool call whose `arguments` arrive in three fragments, `finish_reason: "tool_calls"`. |
| `parallel_tools.sse` | Two parallel tool calls (`index` 0 and 1) whose `arguments` fragments interleave (`tests/adapter_edges.rs`). |

The same files serve the `local` adapter: llama.cpp's `llama-server` speaks
this API on the local socket.

## Anthropic Messages API (`anthropic/`)

* Messages API, `POST /v1/messages` (headers `x-api-key`,
  `anthropic-version`; fields `model`, `max_tokens`, `system`, `messages`,
  `tools`, `stream`; `tool_use` and `tool_result` content blocks):
  <https://platform.claude.com/docs/en/api/messages/create>.
* Streaming (`message_start`, `content_block_start`, `content_block_delta`
  with `text_delta` and `input_json_delta`, `content_block_stop`,
  `message_delta` with `stop_reason` and cumulative `usage.output_tokens`,
  `message_stop`, `ping`, `error`):
  <https://platform.claude.com/docs/en/build-with-claude/streaming>. The tool
  use fixture follows the shape of that page's "Streaming request with tool
  use" example, with its own IDs, text and arguments.

| File | Shows |
|---|---|
| `text.sse` | A text answer with a `ping`, `stop_reason: "end_turn"`. |
| `tool_use.sse` | A text block, then a `tool_use` block whose input arrives as `partial_json` fragments, `stop_reason: "tool_use"`. |
| `error.sse` | An `overloaded_error` event in the middle of an answer. |
| `thinking_two_tools.sse` | A `thinking` block (`thinking_delta`, `signature_delta`), then two `tool_use` blocks, one without input; `message_start` usage with `cache_creation_input_tokens` and `cache_read_input_tokens` (`tests/adapter_edges.rs`). Thinking blocks (the `signature_delta` just before `content_block_stop`) and the prompt-caching usage fields as documented at <https://platform.claude.com/docs/en/build-with-claude/thinking>, <https://platform.claude.com/docs/en/build-with-claude/streaming> and <https://platform.claude.com/docs/en/build-with-claude/prompt-caching>, retrieved 2026-11-28. |

## Keys in the tests

The tests use the placeholder `atenia-test-key-not-a-real-key`, chosen so
that it matches no provider's key format. It exists only to show that a key
reaches the provider's own host in its one header and nowhere else.

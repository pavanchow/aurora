# Protocol 2 · Retiring the inference data port

The [first block](uart.json) found text and token matches after worker
exit. Their locations and owners are unknown. This follow-up changes
transport and its cleanup to test whether those observations recur. It
cannot identify a cause from the difference between two blocks.

Repeat the [frozen four pairs](PROTOCOL.md) once with independent fresh
draws. Keep the model, alphabet, ordering, question, sampling, control
policy, memory interval and scoring. Keep the first block. No selection
based on the model answers. Preserve failed attempts separately.

Move the 96 input bytes and 64-byte answer vectors to a dedicated
virtio-serial port. The console carries fixed lifecycle signals only.
Acquire one additional full observation **post_exit** after the worker
exits and closes the data port. Then unbind its driver and require
acknowledgement before taking T2. The post_exit observation and T2
must be reported separately. A hit in post_exit cannot be called absent
at process exit even if T2 subsequently finds none. The missing page
still applies only to T2. A retained control requires both representations
at post_exit and T2. A short scan with any matches is also adverse and
cannot isolate the effect of coverage. A zero-hit short scan must be
incomplete. The Aurora guest must still cancel, wipe and exit independently.

Require two valid behavioral positive probes in the source and exact use
of the unrelated input in the fresh pair. Do not let failed controls erase
an observed adverse outcome. A complete block with observed residue or
recovery is a valid research result. It must never enable contained mode.

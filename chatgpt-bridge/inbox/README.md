# Task inbox

ChatGPT places one JSON task per file here. Filenames use unique task IDs, for example `task-0001.json`.

The Termux agent must validate the schema and task type before doing anything. A task may contain structured parameters only; it must never contain a shell command or executable source code.

See `../examples/task.example.json`.

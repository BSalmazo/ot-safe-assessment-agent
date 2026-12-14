# Assessment copilot

The terminal workspace and optional local Web interface answer typed questions about identity, protocol, advisories and next steps. The deterministic copilot requires no account or API key. Answers reference evidence positions and keep unknown fields visible. Local history preserves conversation topics, explanations and references. Follow-up decisions record approval to perform manual defensive review. Assessment policy independently controls all operations.

`otsafe chat SESSION --online-ai` explicitly enables the optional OpenAI adapter when `OPENAI_API_KEY` is present. The provider receives only topics, fact types, confidence levels and numeric references. The projection is checked again at the provider boundary. Each conversation instance allows five calls and up to 32 projected facts per call. Provider errors and invalid citations fall back to local analysis. Provider responses are advisory.

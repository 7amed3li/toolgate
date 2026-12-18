# ToolGate

A deterministic firewall between AI agents and real-world tools. Before an agent sends email, runs shell commands, pays an invoice, or posts data, ToolGate evaluates the exact tool call and returns **allow**, **ask**, or **block** with evidence and a deterministic audit receipt.

## Why
AI agents can now act, not just answer. A prompt injection hidden in a webpage or tool result can turn a helpful agent into an exfiltration or deletion tool. ToolGate checks the action at the last responsible moment: right before execution.

## What it checks
- Destructive shell and database patterns
- Credential and sensitive-data references
- Prompt-injection markers
- Every URL and email recipient domain against allowlists
- Formatted payment amounts and split bulk-recipient lists
- Unknown tools and irreversible actions
- Instructions arriving from untrusted web or tool output

## Run
```bash
npm test
npm start
# open http://localhost:4173
```

## Integration
```js
import { evaluate } from './engine.js';
const decision = evaluate(toolCall, policy);
if (decision.verdict !== 'allow') pauseForHuman(decision);
```

23 automated tests cover normal and adversarial cases, including XSS-safe rendering, second-URL exfiltration, external email recipients, split destructive flags, SQL comment spacing, and reversible-flag abuse.

Built for GenHacks 2026, AI, Agentic Systems, Cybersecurity, and Dev Tools track. AI tools were used during development and are disclosed in the Devpost description. No external APIs or paid services are required.

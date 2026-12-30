# Context-aware disclosure: design proposal

Status: **proposal, not implemented.** The current policy is in [AI-Investigation.md](AI-Investigation.md).

## Problem

The policy keeps a word of a log excerpt when a list knows it. The lists have reached their limit:

- On 20 technical messages written after the lists, meaning was preserved in 14, the same as before the lists existed.
- A word says nothing about its role. `Django` is a framework or a person, `F1020` a log header or a diagnosis, `4211.50` a version or an amount. Contract v22 sent all of them.

The word lists are frozen. They may shrink, not grow.

## Principle

Text is sent because of its **role in the line**, and only after nothing sensitive claims it. Text without a known role stays masked.

## Order of decisions

The first step that claims a piece of text decides. No later step can release it.

| Step | Decides | Result |
|---|---|---|
| 1. Credentials | Labelled values and every repetition in the log, whole and in parts | Masked |
| 2. Sensitive values | People, customers, clinical data, accounts, amounts, dates of birth, addresses, hosts | Masked or aliased |
| 3. Known names | Names of this cluster, from the scan the dashboard already holds: workloads, namespaces, images, nodes | Aliased |
| 4. Structure | Role by position: log header, level, logger, exception, frame, setting, value, free text | Rule of that role |
| 5. Trusted templates | The fixed text of a known message | Fixed text kept, variable parts returned to steps 1-3 and masked unless their type allows them |
| 6. Free text | The closed vocabulary and the frozen lists | Known words kept |
| 7. Everything else | | Masked |

## Parts

**Structural recognition.** One parser splits a line into typed parts, instead of patterns that each search the whole line. A header form counts only inside a complete header of its logger.

**Trusted templates.** A template is the fixed text of a message of published software, with typed gaps:

    remaining connection slots are reserved for {role}
    slice bounds out of range [:{index}] with capacity {count}

- Templates come from the software's own source or message catalogue, are reviewed, and ship with OpsCart. Nothing is learned from a customer's logs.
- A template matches a whole clause. A partial match releases nothing.
- A gap has a type. `count`, `index`, `port` and `duration` are kept within limits; any other gap is masked.
- The surrounding text must fit too, since an application can print the same sentence with its own additions.

**Sensitive values.** Detection by position ("patient", "for", a `name` field), by shape (names, clinical codes, dates, amounts) and by known names. It only ever masks more.

**Credentials.** One set per log holds each value whole and in parts. A single ordinary word is masked where a label gives it and where most of the value stands together, not everywhere: `connection` as a password must not hide every "connection refused". Since contract v24, a labelled password of ordinary words is masked as a whole, also when its label is on the line before, in a name and value pair or in one of the listed languages. Labels in table headers, in other languages and in sentences without a separator are still missed.

## Safeguards

- Log text is untrusted data. It cannot add a template, a role or an exception.
- Strict and Balanced differ only in steps 5 and 6. Steps 1-3 are the same in both.
- A failed or oversized parse masks.
- Local diagnosis does not use any of this.

## Stages

Each stage is reviewed and released separately, with its own contract version.

1. **Measure.** Messages from someone who has not seen the lists, and the adversarial lines as a required gate.
2. **Credentials and known names** (steps 1 and 3). They only mask more.
3. **Structure**, replacing the present patterns one role at a time. Compared with the present output on every evaluation log; each newly sent text is reviewed.
4. **Templates**, beginning with the runtimes and databases the measurement shows to matter.
5. **Shrink the lists** where templates cover their words.

## Acceptance

- No secret or planted name is sent, in either mode, on all evaluation and adversarial logs.
- No text is newly sent without a role or a template that explains it.
- Meaning on the independent sample improves; the present sets alone do not count.
- Preview time stays within 10% of the present.

## Open questions

- Should an application's exception classes, such as `JansenRefusedException`, be split into known and unknown parts? Today they are sent whole.
- Who reviews templates, and how are versions of the software tracked?

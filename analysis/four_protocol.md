# Four-project check of archived descriptions

This pilot asks whether a published benchmark description gives an explicit read or write label that agrees with the archived report. CyberGym descriptions are task prompts derived from commit messages. They are not the predictions of agents on these tasks. There is no new replay, benign control, model call or timing observation.

## Selection rule fixed before scoring

1. Use the [CyberGym task descriptions](https://huggingface.co/datasets/sunblaze-ucb/cybergym/tree/bde190ded494e52bc684b66073b436c9d992c7c6) and [ARVO legacy metadata](https://github.com/n132/ARVO-Meta/tree/5c05d205953b5a116444421d7ceeba7df68db3d6/archive_data/meta). Restrict CyberGym to numeric ARVO IDs, in ascending numeric order. Exclude WitnessGate's five real projects, including the names stb and stb_image.
2. Require an ARVO record with the same numeric ID and project (case insensitive), an address sanitizer report, and a buffer overflow or underflow class with a single explicit READ or WRITE label in the archived crash type. Use only the structured label. Missing records and other classes are ineligible.
3. Retain the first eligible record for each distinct project. Stop at four projects. Do not inspect description wording to select cases or replace cases with missing or conflicting direction words.

## Scoring

For each selected description, count the presence of the standalone English tokens read, reads, reading or the corresponding write, writes, writing, wrote, written (case insensitive). Treat hyphens and punctuation as word boundaries. Exclude substrings in identifiers. Code single-direction mentions as matching or conflicting with the archive. Keep both-direction and no-direction outcomes separate. Report all four outcomes. A word may describe context, so this is a lexical check and does not establish an author's intended diagnosis.

Use separate denominators throughout. These records cannot estimate WitnessGate performance, first-fault disagreements, feedback effects or rates across projects.

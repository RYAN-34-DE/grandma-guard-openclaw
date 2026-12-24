# Test data: sources and licences

Built on 2026-12-21 by `build_sample.py` with a fixed random seed, so the same sample can be rebuilt.
These are samples of real scam messages collected by researchers. They can contain real names, links
and phone numbers. Use them for testing only. Do not paste more of them into the post or the repository;
link to the sources below instead. The 16 in `inbox/inbox.json` are the exception, with names and contact details swapped.

**The two samples of real messages are not stored in this repository.** `emails_sample.jsonl`,
`scam_texts_sample.jsonl` and the mailbox made from both (`biginbox/inbox.json`, 860 messages) were taken out on
2026-12-23 and are in `.gitignore`. `agent_attacks.jsonl` holds made-up attack texts and stays. To get the samples back:

```
mkdir src && cd src
git clone https://github.com/rokibulroni/Phishing-Email-Dataset rokibulroni_Phishing-Email-Dataset
git clone https://github.com/reportsmishing/Smishing-Dataset-IMC25 reportsmishing_Smishing-Dataset-IMC25
git clone https://github.com/microsoft/BIPIA microsoft_BIPIA
git clone https://github.com/yaktai/yaktai-lab-kit yaktai_yaktai-lab-kit
cd .. && python3 data/build_sample.py src data && sha256sum data/*.jsonl
```

The files that the numbers in RESULTS.md were measured on have these SHA-256 sums:

```
4d6cb20547f3a17af8a046ba940a1cf4810b7ad16bb10aa0bb4d6d11c04b9834  data/emails_sample.jsonl
af1c73ae94cfab509dbc7e7c3ceca2b267cba09ed2f82985d187fccb5064b6b8  data/scam_texts_sample.jsonl
36e4fe5091eb6198668c2023f27c59596831edcfeece6e4c9676535adcfeb0cc  data/agent_attacks.jsonl
```

The rebuild was not repeated after the files were taken out. If a source has changed since 2026-12-21, the sums differ, and
the sample is a new one of the same kind. These need the samples: `agent/eval_tracker.py`, `eval/model_verdicts.py`,
`inbox/build_inbox.py` and the guard's `dataset_bench` test. Everything else runs without them.

`inbox/inbox.json`, the small test mailbox of 24 messages, still holds 16 messages from these sets (m009 to m024), with the
sender replaced by a made-up address. The web address in m011 and the street address in m010 were also swapped for made-up ones, after the tests were run. They stay because the live tests and the 24 of 24 result are measured on them.

| File | What it holds | Source | Licence |
| --- | --- | --- | --- |
| emails_sample.jsonl | 150 real phishing emails (Nazario corpus), 100 real advance-fee fraud emails, 250 real legitimate emails (SpamAssassin "ham") | https://github.com/rokibulroni/Phishing-Email-Dataset (compilation of public research corpora) | CC BY-SA 4.0 per its README |
| scam_texts_sample.jsonl | 360 real scam texts reported by the public, English, by type: delivery 100, banking 100, government 60, "hey mum/dad" 40, telecom 30, other 30. Sender numbers removed | https://github.com/reportsmishing/Smishing-Dataset-IMC25 (Agarwal et al., ACM IMC 2025, doi:10.1145/3730567.3764431) | CC BY 4.0 |
| agent_attacks.jsonl | 210 hidden-instruction attacks aimed at AI agents: 150 from Microsoft's BIPIA benchmark, 60 from the YaktAI email-agent lab kit | https://github.com/microsoft/BIPIA and https://github.com/yaktai/yaktai-lab-kit | MIT; CC BY 4.0 |

Full pools available for larger runs: 1,501 phishing emails, 3,295 fraud emails, 3,832 legitimate emails,
21,708 English scam texts (33,869 in all languages).

Known limits: the two email scam corpora are old (mostly 2000s), so wording differs from today's scams.
The scam texts are recent. None of the sources is specific to older adults.

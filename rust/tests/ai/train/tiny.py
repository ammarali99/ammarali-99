#!/usr/bin/env python3
"""Makes rust/tests/ai/tiny.litertlm, a real file for LiteRT-LM that is small enough for the tests of the app.

  tiny.py --data DIR --file F.litertlm     DIR is what simulate.py made. Needs requirements.txt

It has two thin layers, was trained for a minute and knows nothing. All it learned is to answer with the letter of a choice,
so that the tests see the whole way: the download, the library, the question and a pick from the list.
"""

import argparse
import random
import tempfile
from pathlib import Path

import train


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--data", type=Path, required=True)
    args.add_argument("--file", type=Path, required=True)
    args = args.parse_args()
    import torch
    from transformers import Gemma3ForCausalLM, Gemma3TextConfig

    random.seed(1)
    torch.manual_seed(1)
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work) / "model"
        train.pretend(folder, args.data)  # Only for its tokenizer.
        config = Gemma3TextConfig.from_pretrained(folder)
        config.hidden_size, config.intermediate_size, config.num_hidden_layers = 32, 64, 2
        config.num_attention_heads, config.head_dim, config.query_pre_attn_scalar = 2, 16, 16
        config.layer_types = config.layer_types[:2]
        model = Gemma3ForCausalLM(config)
        from transformers import AutoTokenizer

        tokenizer = AutoTokenizer.from_pretrained(folder)
        lines = train.read(args.data / "train.jsonl")
        learner = torch.optim.AdamW(model.parameters(), lr=3e-3)
        for step in range(500):
            line = random.choice(lines)
            ask = tokenizer.encode(train.turn(line["text"]), add_special_tokens=False)
            letter = tokenizer.encode(line["answer"], add_special_tokens=False)
            loss = torch.nn.functional.cross_entropy(model(torch.tensor([ask])).logits[0, -1:], torch.tensor(letter[-1:]))
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            learner.step()
            learner.zero_grad()
            if step % 100 == 0:
                print(f"step {step}: loss {loss.item():.2f}")
        model.save_pretrained(folder)
        train.convert(Path(work), args.file.resolve())


if __name__ == "__main__":
    main()

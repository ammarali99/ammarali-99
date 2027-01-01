#!/usr/bin/env python3
"""Trains Gemma 4 E2B with the same faults and the same text as the small model, on a graphics card. e2b_colab.ipynb
starts this, on a free computer of Google.

  e2b.py --train --data DIR --out DIR   trains a small addition to the model (LoRA). Say it again to go on
  e2b.py --whole --out DIR              puts the addition into the model, for the conversion. Needs about 12 GB of memory

Needs torch, transformers, peft, accelerate and bitsandbytes. The model itself stays as Google made it, in 4 bit, or it
wouldn't fit. What is learned is a file of some 50 MB.
"""

import argparse
import json
import math
import random
import shutil
import sys
import time
from pathlib import Path

import train

MODEL = "google/gemma-4-E2B-it"  # Apache 2.0, no login needed.
COMMIT = "4adf15748de9e1a0097b6274cee9c15836c41c37"
# Only the part that reads text. The ones for pictures and sound stay out.
PARTS = r"(?:.*language_model\.)?(?:model\.)?layers\.\d+\.(?:self_attn|mlp)\.(?:q|k|v|o|gate|up|down)_proj"
BATCH, TOGETHER, RATE = 4, 2, 1e-4


def load(name, four_bit):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    which = {} if Path(name).is_dir() else {"revision": COMMIT}
    how = {"dtype": torch.float16 if torch.cuda.is_available() else torch.float32}
    if four_bit:
        how |= {
            "device_map": {"": 0},
            "quantization_config": BitsAndBytesConfig(
                load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_compute_dtype=torch.float16
            ),
        }
    return AutoModelForCausalLM.from_pretrained(name, **which, **how), AutoTokenizer.from_pretrained(name, **which)


def own_turn(tokenizer):
    """The text in this model's own form, without thinking."""

    def turn(text):
        said = [{"role": "user", "content": text.strip()}]
        return tokenizer.apply_chat_template(said, tokenize=False, add_generation_prompt=True, enable_thinking=False)

    return turn


def learn(args):
    import torch
    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training

    four_bit, out = torch.cuda.is_available(), args.out
    if not four_bit and not Path(args.model).is_dir():
        sys.exit("There's no graphics card. In Colab: Runtime, Change runtime type, T4 GPU. Then begin again at step 1.")
    out.mkdir(parents=True, exist_ok=True)
    if (out / "done").exists():
        return print("It's trained already")
    model, tokenizer = load(args.model, four_bit)
    # Everything else is as for the small model.
    train.turn = own_turn(tokenizer)
    letters = train.letters_of(tokenizer)
    lines = train.read(args.data / "train.jsonl")
    ready = train.prepared(lines[: args.examples or None], tokenizer)
    check = min(96, len(ready) // 5)
    ready, to_check = ready[check:], ready[:check]
    steps = max(1, len(ready) // (BATCH * TOGETHER))
    if four_bit:
        model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    state, step = out / "state.json", 0
    if state.exists():
        step = json.loads(state.read_text())["step"]
        model = PeftModel.from_pretrained(model, out / f"addition-{step}", is_trainable=True)
        print(f"Going on at step {step} of {steps}")
    else:
        model = get_peft_model(model, LoraConfig(r=16, lora_alpha=16, target_modules=PARTS, task_type="CAUSAL_LM"))
    mine = [p for p in model.parameters() if p.requires_grad]
    print(f"{len(ready)} examples, {steps} steps, {sum(p.numel() for p in mine) / 1e6:.1f} million numbers to train", flush=True)
    optimizer = torch.optim.AdamW(mine, lr=RATE)

    def keep():
        """The addition first, and only then the note which one counts."""
        model.save_pretrained(out / f"addition-{step}")
        part = out / "state.part"
        part.write_text(json.dumps({"step": step}))
        part.replace(state)
        for old in out.glob("addition-*"):
            if old.name != f"addition-{step}":
                shutil.rmtree(old)
        print(f"Saved at step {step}", flush=True)

    order = list(range(len(ready)))
    random.Random(train.SEED).shuffle(order)
    began = saved = time.monotonic()
    first, losses = step, []
    model.train()
    while step < steps:
        for group in optimizer.param_groups:
            group["lr"] = RATE * min(1, (step - first + 1) / 20) * (0.1 + 0.45 * (1 + math.cos(math.pi * step / steps)))
        for part in range(TOGETHER):
            at = (step * TOGETHER + part) * BATCH
            batch = [ready[n] for n in order[at : at + BATCH]]
            says = torch.log_softmax(scores(model, batch), -1)
            goals = [(n, torch.tensor(goal, device=says.device)) for n, (_, goal, _) in enumerate(batch)]
            loss = -sum((says[n, letters[: len(goal)]] * goal).sum() for n, goal in goals) / len(batch) / TOGETHER
            loss.backward()
            losses.append(loss.item() * TOGETHER)
        torch.nn.utils.clip_grad_norm_(mine, 1.0)
        optimizer.step()
        optimizer.zero_grad(set_to_none=True)
        step += 1
        if step % 10 == 0 or step == steps:
            left = (time.monotonic() - began) / (step - first) * (steps - step) / 60
            print(f"Step {step} of {steps}: loss {sum(losses[-20:]) / len(losses[-20:]):.3f}, {left:.0f} min left", flush=True)
        if step < steps and time.monotonic() - saved > args.save_every * 60:
            keep()
            saved = time.monotonic()
    keep()
    train.last_scores = scores
    model.eval()
    print(f"After: {train.checked(model, to_check, letters)}")
    (out / "done").write_text("")


def scores(model, batch):
    """As in train.py, on the graphics card."""
    import torch

    longest = max(len(tokens) for tokens, *_ in batch)
    ids = torch.tensor([[0] * (longest - len(tokens)) + tokens for tokens, *_ in batch], device=model.device)
    mask = torch.tensor([[0] * (longest - len(tokens)) + [1] * len(tokens) for tokens, *_ in batch], device=model.device)
    return model(input_ids=ids, attention_mask=mask, use_cache=False, logits_to_keep=1).logits[:, -1].float()


def whole(args):
    from peft import PeftModel

    step = json.loads((args.out / "state.json").read_text())["step"]
    model, tokenizer = load(args.model, False)
    model = PeftModel.from_pretrained(model, args.out / f"addition-{step}").merge_and_unload()
    model.save_pretrained(args.whole_at / "model")
    tokenizer.save_pretrained(args.whole_at / "model")
    print(f"The whole model is in {args.whole_at}")


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = args.add_mutually_exclusive_group(required=True)
    what.add_argument("--train", action="store_true")
    what.add_argument("--whole", action="store_true")
    args.add_argument("--model", default=MODEL, help="another one, or a folder")
    args.add_argument("--data", type=Path, metavar="DIR")
    args.add_argument("--out", type=Path, metavar="DIR", required=True)
    args.add_argument("--whole-at", type=Path, metavar="DIR", default=Path("whole"))
    args.add_argument("--examples", type=int, default=6000, help="0 for all of them")
    args.add_argument("--save-every", type=float, default=10, metavar="MINUTES")
    args = args.parse_args()
    return learn(args) if args.train else whole(args)


if __name__ == "__main__":
    sys.exit(main())

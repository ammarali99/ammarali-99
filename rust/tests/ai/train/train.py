#!/usr/bin/env python3
"""Trains FunctionGemma 270M to choose the next step, on a processor without a graphics card.

  train.py --get DIR                                       loads the model that Google made, and checks it by its SHA-256
  train.py --model DIR --data DIR --out DIR --minutes 300  trains. Say it again to go on where it stopped. Exit code 75:
                                                           the time was over, and there's more to do
  train.py --convert DIR --file F.litertlm                 makes the file for the phone out of --out, in 8 bit
  train.py --same-tokens DIR --file F.litertlm --data DIR  do training and LiteRT-LM read a text in the same way?
  train.py --pretend DIR                                   makes a tiny model that knows nothing, to try all this without
                                                           Google's model

Needs requirements.txt. The data comes from simulate.py. How good the model is, `try_model.py --way letter` says, and it
asks the converted file, because 8 bit can change the answers.

What is trained: everything but the table of words, which is two thirds of this model and already knows our words. The loss
looks only at the one letter of the answer. Its target isn't just the best letter: the simulator gives every choice a value,
and of two that are nearly as good, neither is wrong.
"""

import argparse
import hashlib
import json
import math
import os
import random
import shutil
import sys
import time
import urllib.request
from pathlib import Path

MODEL = "unsloth/functiongemma-270m-it"  # A copy of google/functiongemma-270m-it that needs no login.
COMMIT = "79eaaa84125b897f5a0ad6638362b864fec813ad"
# The large files by their hash. The small ones are pinned by the commit, and their hashes get printed.
FILES = {
    "model.safetensors": "af4f8a7c4c5eb82291759fd828720c7bcfcb92a5274556d13dde3caccf5f427b",
    "tokenizer.json": "b6b09a0b4a803ad453063ca4bb49a784540e8120004e2450e025df2b27d41fb2",
    "tokenizer.model": "aa009fcbc3589a9904d30d04834094fea4653c2ac6d2de2cd1262d4f7a50ceb3",
    "config.json": None,
    "generation_config.json": None,
    "tokenizer_config.json": None,
    "special_tokens_map.json": None,
    "added_tokens.json": None,
    "chat_template.jinja": None,
}
# The user's turn in the model's own form, as LiteRT-LM writes it. `--same-tokens` compares the two.
TURN = "<bos><start_of_turn>user\n{}<end_of_turn>\n<start_of_turn>model\n"


def turn(text):
    """LiteRT-LM drops the empty end of a message for some models and keeps it for others. So nobody sends one: whoever asks
    the model has to take the last new line off the text first."""
    return TURN.format(text.strip())


LETTERS = "ABCDEFGHIJKL"
SOFTNESS = 1.5  # Points. A choice that's so much worse is still a third as good a target.
BATCH, RATE, WARM_UP, SEED = 8, 4e-5, 40, 1
CHECKED = 256  # So many of the training lines are only used to see whether it learns.
SAVE_EVERY = 30 * 60
MORE = 75  # The exit code for "the time was over".


def say(text):
    print(text, flush=True)


def sha256(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def get(folder):
    folder.mkdir(parents=True, exist_ok=True)
    for name, known in FILES.items():
        path = folder / name
        if not path.exists() or known and sha256(path) != known:
            part = path.with_suffix(path.suffix + ".part")
            url = f"https://huggingface.co/{MODEL}/resolve/{COMMIT}/{name}"
            for attempt in range(4):
                try:
                    with urllib.request.urlopen(url, timeout=60) as its, open(part, "wb") as file:
                        shutil.copyfileobj(its, file, 1 << 20)
                    break
                except OSError as e:
                    if attempt == 3:
                        sys.exit(f"{url}: {e}")
                    time.sleep(5 * 2**attempt)
            part.replace(path)
        its = sha256(path)
        if known and its != known:
            sys.exit(f"{name} is another file: SHA-256 {its}, not {known}")
        say(f"{its} {name}{'' if known else ' (pinned by the commit only)'}")


def read(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def load(folder):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(folder)
    model = AutoModelForCausalLM.from_pretrained(folder, dtype=torch.float32, attn_implementation="sdpa")
    return model, tokenizer


def letters_of(tokenizer):
    """The number of each letter. Each must be a single token after the model's turn begins."""
    start = tokenizer.encode(turn("x"), add_special_tokens=False)
    numbers = []
    for letter in LETTERS:
        its = tokenizer.encode(turn("x") + letter, add_special_tokens=False)
        if its[:-1] != start:
            sys.exit(f"{letter} isn't a token of its own")
        numbers.append(its[-1])
    return numbers


def prepared(lines, tokenizer):
    """[(tokens, [chance of each letter], values)]"""
    ready = []
    for line in lines:
        values = [line["value"][step] for step in line["choices"]]
        aims = [line.get("aim", line["value"])[step] for step in line["choices"]]
        parts = [math.exp((aim - max(aims)) / SOFTNESS) for aim in aims]
        ready.append(
            (tokenizer.encode(turn(line["text"]), add_special_tokens=False), [p / sum(parts) for p in parts], values)
        )
    return ready


def last_scores(model, batch):
    """The model's scores for the token after each text. Padded on the left, so that it's the last one of each."""
    import torch

    longest = max(len(tokens) for tokens, *_ in batch)
    ids = torch.zeros(len(batch), longest, dtype=torch.long)
    mask = torch.zeros_like(ids)
    for n, (tokens, *_) in enumerate(batch):
        ids[n, longest - len(tokens) :] = torch.tensor(tokens)
        mask[n, longest - len(tokens) :] = 1
    places = (mask.cumsum(-1) - 1).clamp(min=0)
    return model(input_ids=ids, attention_mask=mask, position_ids=places, use_cache=False, logits_to_keep=1).logits[:, -1].float()


def checked(model, ready, letters):
    """How often it takes one that's within 2 points of the best, how many points it loses, and how often it says
    something that isn't on the list."""
    import torch

    fine = lost = outside = 0
    with torch.no_grad():
        for at in range(0, len(ready), 16):
            batch = ready[at : at + 16]
            for token, (_, _, values) in zip(last_scores(model, batch).argmax(-1).tolist(), batch):
                if token not in letters[: len(values)]:
                    outside += 1
                    continue
                loss = max(values) - values[letters.index(token)]
                lost += loss
                fine += loss <= 2
    said = max(len(ready) - outside, 1)
    return f"{fine / len(ready):.1%} fine, {lost / said:.2f} points below the best, {outside} outside the list (of {len(ready)})"


def order_of(many, epoch):
    """Which lines come when. Always the same, so that a second job goes on exactly."""
    order = list(range(many))
    random.Random(f"{SEED} {epoch}").shuffle(order)
    return order


def save(path, **what):
    """All or nothing: a job can be stopped while it saves."""
    import torch

    part = path.with_suffix(".part")
    torch.save(what, part)
    os.replace(part, path)


def train(args):
    import torch

    torch.manual_seed(SEED)
    torch.set_num_threads(args.threads or os.cpu_count() or 1)
    began, out = time.monotonic(), args.out
    out.mkdir(parents=True, exist_ok=True)
    if (out / "done").exists():
        return say("It's trained already")
    model, tokenizer = load(args.model)
    letters = letters_of(tokenizer)
    data = args.data / "train.jsonl"
    lines = read(data)
    check = min(64 if args.examples else CHECKED, len(lines) // 5)
    if args.examples:
        lines = lines[: args.examples + check]
    ready = prepared(lines, tokenizer)
    ready, to_check = ready[check:], ready[:check]
    steps_in_epoch = len(ready) // BATCH
    steps = max(1, int(steps_in_epoch * args.epochs))

    model.get_input_embeddings().weight.requires_grad_(False)  # The output uses the same table.
    model.train()
    mine = {name: p for name, p in model.named_parameters() if p.requires_grad}
    say(f"{len(ready)} examples, {steps} steps of {BATCH}, {sum(p.numel() for p in mine.values()) / 1e6:.0f} million numbers to train")
    flat = [p for p in mine.values() if p.ndim < 2]
    groups = [{"params": [p for p in mine.values() if p.ndim >= 2], "weight_decay": 0.01}, {"params": flat, "weight_decay": 0.0}]
    optimizer = torch.optim.AdamW(groups, lr=args.rate)

    def rate_at(step):
        warm = min(1.0, (step + 1) / min(WARM_UP, max(steps // 10, 1)))
        return args.rate * warm * (0.1 + 0.9 * 0.5 * (1 + math.cos(math.pi * step / steps)))

    # What a saved state has to fit to.
    about = {"data": sha256(data), "steps": steps, "batch": BATCH, "rate": args.rate}
    step, state = 0, out / "state.pt"
    if state.exists():
        kept = torch.load(state, weights_only=True)
        if kept["about"] != about:
            sys.exit(f"{state} belongs to another training: {kept['about']}, not {about}")
        for name, parameter in mine.items():
            parameter.data.copy_(kept["model"][name])
        optimizer.load_state_dict(kept["optimizer"])
        step = kept["step"]
        say(f"Going on at step {step}")
    else:
        say(f"Before: {checked(model, to_check, letters)}")

    def keep():
        its = {name: p.detach() for name, p in mine.items()}
        save(state, about=about, step=step, model=its, optimizer=optimizer.state_dict())
        say(f"Saved at step {step}")

    saved = started = time.monotonic()
    done_here, losses = 0, []
    while step < steps:
        epoch, place = divmod(step, steps_in_epoch)
        batch = [ready[n] for n in order_of(len(ready), epoch)[place * BATCH : (place + 1) * BATCH]]
        for group in optimizer.param_groups:
            group["lr"] = rate_at(step)
        says = torch.log_softmax(last_scores(model, batch), -1)
        loss = -sum((says[n, letters[: len(goal)]] * torch.tensor(goal)).sum() for n, (_, goal, _) in enumerate(batch)) / len(batch)
        if not torch.isfinite(loss):
            sys.exit(f"Step {step}: the loss isn't a number")
        loss.backward()
        torch.nn.utils.clip_grad_norm_(list(mine.values()), 1.0)
        optimizer.step()
        optimizer.zero_grad(set_to_none=True)
        step, done_here = step + 1, done_here + 1
        losses.append(loss.item())
        now = time.monotonic()
        if step % 25 == 0 or step == steps:
            a_step = (now - started) / done_here
            left = a_step * (steps - step) / 60
            say(f"Step {step} of {steps}: loss {sum(losses[-25:]) / len(losses[-25:]):.3f}, {a_step / BATCH:.2f} s an example, {left:.0f} min left")
        if step % 250 == 0:
            say(f"  {checked(model, to_check, letters)}")
        over = now - began > args.minutes * 60
        if step < steps and (over or now - saved > SAVE_EVERY):
            keep()
            saved = time.monotonic()
            if over:
                say(f"The time is over at step {step} of {steps}")
                return MORE
    say(f"After: {checked(model, to_check, letters)}")
    finished = out / "model"
    model.save_pretrained(finished, safe_serialization=True)
    for name in FILES:
        if name not in ("model.safetensors", "config.json") and (args.model / name).exists():
            shutil.copy(args.model / name, finished / name)
    its_hash = sha256(args.model / "model.safetensors")
    tells = {
        "base": f"{MODEL}@{COMMIT}" if its_hash == FILES["model.safetensors"] else "a pretend model", "speaks": "letter-1", "examples": len(ready), "steps": steps, "data_sha256": about["data"],
        "changed": "We changed this file: trained to choose the next step of a network repair",
        "notice": "Gemma is provided under and subject to the Gemma Terms of Use found at ai.google.dev/gemma/terms",
    }  # fmt: skip
    (out / "about.json").write_text(json.dumps(tells, indent=1) + "\n", encoding="utf-8")
    (out / "done").write_text("")
    state.unlink(missing_ok=True)


def is_gemma4(folder):
    return json.loads((folder / "model" / "config.json").read_text(encoding="utf-8"))["model_type"].startswith("gemma4")


def convert(folder, file):
    """For the processor of a phone. The longest text has about 300 tokens. 8 bit, and 4 for Gemma 4 as Google's own file
    has it, because that is ten times as large."""
    import tempfile

    from litert_torch.generative.export_hf import export

    began = time.monotonic()
    large = is_gemma4(folder)
    with tempfile.TemporaryDirectory(dir=file.parent) as work:
        export.export(
            model=str(folder / "model"),
            output_dir=work,
            task="text_generation",
            target="cpu",
            quantization_recipe="dynamic_wi4b32_afp32" if large else "dynamic_wi8_afp32",
            prefill_lengths=[128, 512],
            cache_length=1024,
            llm_metadata_max_num_tokens_override=1024,
            use_jinja_template=False,
            litert_lm_llm_metadata_override="none",  # Our own tokenizer and chat form count.
            jinja_chat_template_override="",
        )
        made = list(Path(work).rglob("*.litertlm"))
        if len(made) != 1:
            sys.exit(f"The conversion made {[str(path) for path in Path(work).rglob('*')]}")
        shutil.move(made[0], file)
    say(f"{file}: {file.stat().st_size} bytes, SHA-256 {sha256(file)}, in {time.monotonic() - began:.0f} s")


def same_tokens(folder, file, data):
    """A model that reads other tokens than it was trained with guesses."""
    import litert_lm as lm
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(folder / "model")
    asks = turn
    if is_gemma4(folder):
        import e2b

        asks = e2b.own_turn(tokenizer)
    lm.set_min_log_severity(lm.LogSeverity.ERROR)
    texts = [line["text"] for line in read(data / "held_out.jsonl")[:300]]
    with lm.Engine(str(file), backend=lm.Backend.CPU(thread_count=2), max_num_tokens=1024) as engine:
        for text in texts:
            with engine.create_conversation() as conversation:
                shown = conversation.render_message_to_string({"role": "user", "content": [{"type": "text", "text": text.strip()}]})
            ours = tokenizer.encode(asks(text), add_special_tokens=False)
            theirs = list(engine.tokenize(shown))
            # The first token is put before it by the engine itself.
            if theirs[:1] != ours[:1]:
                theirs = [engine.bos_token_id, *theirs]
            if theirs != ours:
                sys.exit(f"LiteRT-LM reads another text:\n{shown!r}\n{theirs}\nTraining had:\n{asks(text)!r}\n{ours}")
    say(f"The same tokens in {len(texts)} texts")


def pretend(folder, data):
    """A tiny Gemma 3 with a small tokenizer of its own."""
    from tokenizers import Tokenizer, decoders, models, normalizers, trainers
    from transformers import Gemma3ForCausalLM, Gemma3TextConfig, PreTrainedTokenizerFast

    folder.mkdir(parents=True, exist_ok=True)
    texts = [line["text"] for line in read(data / "train.jsonl")[:2000]]
    plain = Tokenizer(models.BPE(byte_fallback=True, unk_token="<unk>", fuse_unk=True))
    plain.normalizer = normalizers.Replace(" ", "\u2581")
    plain.decoder = decoders.Sequence([decoders.Replace("\u2581", " "), decoders.ByteFallback(), decoders.Fuse()])
    special = ["<pad>", "<eos>", "<bos>", "<unk>", "<start_of_turn>", "<end_of_turn>"]
    # Without this, a letter would be one token with the end of the line before it.
    lines = [part for text in texts for line in text.split("\n") for part in (line, "\n", "user", "model")]
    alphabet = [chr(n) for n in range(33, 127)] + ["\n"]
    plain.train_from_iterator(lines, trainers.BpeTrainer(vocab_size=1024, special_tokens=special, initial_alphabet=alphabet))
    tokenizer = PreTrainedTokenizerFast(
        tokenizer_object=plain, bos_token="<bos>", eos_token="<end_of_turn>", pad_token="<pad>", unk_token="<unk>"
    )
    tokenizer.chat_template = (
        "{{ bos_token }}{% for m in messages %}{{ '<start_of_turn>' + ('model' if m['role'] == 'assistant' else m['role']) + '\n' "
        "+ m['content'] + '<end_of_turn>\n' }}{% endfor %}{% if add_generation_prompt %}{{ '<start_of_turn>model\n' }}{% endif %}"
    )
    tokenizer.save_pretrained(folder)
    config = Gemma3TextConfig(
        vocab_size=len(tokenizer), hidden_size=128, intermediate_size=256, num_hidden_layers=6, num_attention_heads=4,
        num_key_value_heads=1, head_dim=32, query_pre_attn_scalar=32, sliding_window=512, max_position_embeddings=2048,
        pad_token_id=0, bos_token_id=2, eos_token_id=5,
    )  # fmt: skip
    Gemma3ForCausalLM(config).save_pretrained(folder)
    say(f"A pretend model: {sum(f.stat().st_size for f in folder.iterdir()) / 1e6:.1f} MB")


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--get", type=Path, metavar="DIR")
    args.add_argument("--pretend", type=Path, metavar="DIR")
    args.add_argument("--model", type=Path, metavar="DIR")
    args.add_argument("--data", type=Path, metavar="DIR")
    args.add_argument("--out", type=Path, metavar="DIR")
    args.add_argument("--convert", type=Path, metavar="DIR")
    args.add_argument("--same-tokens", type=Path, metavar="DIR")
    args.add_argument("--file", type=Path, metavar="FILE")
    args.add_argument("--minutes", type=float, default=300)
    args.add_argument("--examples", type=int, default=0, help="only so many, to measure")
    args.add_argument("--epochs", type=float, default=1.0, help="how often it sees every example")
    args.add_argument("--rate", type=float, default=RATE)
    args.add_argument("--threads", type=int, default=0)
    args = args.parse_args()
    if args.get:
        return get(args.get)
    if args.pretend and args.data:
        return pretend(args.pretend, args.data)
    if args.convert and args.file:
        return convert(args.convert, args.file)
    if args.same_tokens and args.file and args.data:
        return same_tokens(args.same_tokens, args.file, args.data)
    if args.model and args.data and args.out:
        return train(args)
    sys.exit("Say what to do: see --help")


if __name__ == "__main__":
    sys.exit(main())

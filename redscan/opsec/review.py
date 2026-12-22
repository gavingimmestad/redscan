"""What no program can see: your accounts, your phone, and whether you could get back in.

Each question is one thing that decides how bad a bad day gets. Answers stay in ``~/.redscan``.
"""

from __future__ import annotations

from datetime import datetime
from typing import NamedTuple

from . import store
from .base import Check

DAYS = 180                  # after which an answer is asked for again
ANSWERS = ("yes", "no", "skip")


class Question(NamedTuple):
    id: str
    group: str
    title: str
    ask: str
    why: str
    how: str
    state: str = "fix"      # what a no is: "fix", or "look" where it is up to you


ACCOUNTS, MONEY, PHONE, HOME = "Accounts", "Money", "Phone", "Files and home"
QUESTIONS = (
    Question("mail", ACCOUNTS, "Second step on your email",
             "Does your main email ask for a second step when you sign in somewhere new?",
             "whoever gets into your email can reset every other password",
             "In your email account's security settings, turn on 2-step verification or a passkey."),
    Question("app", ACCOUNTS, "Codes by text message",
             "Is that second step an app, a passkey or a security key, and not a text message?",
             "a thief can talk a phone company into moving your number to their phone",
             "Add a passkey or an authenticator app there, then remove the phone number.", "look"),
    Question("manager", ACCOUNTS, "Password manager",
             "Does a password manager keep a different password for every site?",
             "one site's leak opens every account that shares its password",
             "Start with the one in your browser or phone, and change your email's password first."),
    Question("codes", ACCOUNTS, "Recovery codes",
             "Are your recovery codes somewhere other than this computer and your phone?",
             "if you lose the phone, you lose the accounts it unlocks",
             "Each account's security page has them. Print them and keep them with your papers."),
    Question("recovery", ACCOUNTS, "Recovery address and number",
             "Are the recovery address and phone number on your email still yours?",
             "whoever has the old number can take the account",
             "Look at them in your email account's security settings."),
    Question("sessions", ACCOUNTS, "Old devices",
             "Have you signed old phones and computers out of your accounts?",
             "a sold or lost device that is still signed in needs no password",
             "Your email's security settings list the devices. Sign out those you don't have.",
             "look"),
    Question("bank", MONEY, "Second step on your money",
             "Do your bank and payment apps ask for a second step?",
             "a password alone can empty them", "Turn it on in each one's security settings."),
    Question("alerts", MONEY, "Payment alerts",
             "Does your bank tell you about every payment right away?",
             "a payment you report soon is easier to get back",
             "In your bank's app, turn on notifications for every transaction.", "look"),
    Question("freeze", MONEY, "Credit freeze",
             "In the US: is your credit frozen at Equifax, Experian and TransUnion?",
             "with your details, someone can borrow in your name",
             "Freeze it on all three sites. It is free, and you can lift it when you need credit.",
             "look"),
    Question("call", MONEY, "Urgent calls for money",
             "Would you and your family hang up and call back before sending money?",
             "a voice can be faked from a short recording",
             "Agree on it with them, and on a word only you know.", "look"),
    Question("lock", PHONE, "Phone lock",
             "Does your phone lock itself, with six digits or more?",
             "it holds your email, your codes and your bank",
             "Set a longer code in its security settings, and lock after a minute at most."),
    Question("find", PHONE, "Lost phone",
             "Could you find, lock and erase your phone from another device?",
             "whoever finds it has all the time they need",
             "Turn on Find My (iPhone) or Find Hub (Android), and try it once."),
    Question("sim", PHONE, "Number lock",
             "Has your phone company locked your number against being moved?",
             "text message codes go to whoever has the number",
             "Ask for a number lock or port-out PIN in its app or by phone.", "look"),
    Question("restore", HOME, "A copy you have tried",
             "Is there a copy of your files that isn't plugged in, and have you opened one from it?",
             "ransomware also encrypts the drives that are plugged in",
             "Copy them to a USB drive, open a few there, and put it in a drawer."),
    Question("router", HOME, "Router",
             "Does your router have its own admin password and its latest software?",
             "all your traffic goes through it, and default passwords are public",
             "Open its address in a browser (often 192.168.1.1), or its app."),
)
_BY_ID = {question.id: question for question in QUESTIONS}


def _kept() -> dict[str, dict]:
    return {key: said for key, said in store.load("review").items()
            if key in _BY_ID and isinstance(said, dict) and said.get("answer") in ANSWERS}


def answer(key: object, said: object) -> None:
    if key not in _BY_ID or said not in ANSWERS:
        raise ValueError("that isn't one of the questions, or not an answer to it")
    store.save("review", _kept() | {key: {"answer": said, "when": f"{datetime.now():%Y-%m-%d}"}})


def _old(said: dict, now: datetime) -> bool:
    try:
        return (now - datetime.strptime(str(said.get("when")), "%Y-%m-%d")).days > DAYS
    except ValueError:
        return True


def due(now: datetime) -> list[Question]:
    """The questions without an answer, or with one too old to rely on."""
    kept = _kept()
    return [question for question in QUESTIONS
            if question.id not in kept or _old(kept[question.id], now)]


def checks(now: datetime) -> list[Check]:
    kept, waiting = _kept(), len(due(now))
    found = [Check(one.state, one.title, one.why, one.how) if kept[one.id]["answer"] == "no" else
             Check("ok", one.title, "you said yes")
             for one in QUESTIONS if one.id in kept and kept[one.id]["answer"] != "skip"]
    if waiting:
        found.append(Check("look", "Questions to answer", f"{waiting} of {len(QUESTIONS)}"))
    return found


def look(now: datetime) -> dict:
    """Every question with its answer, for the app and --json."""
    kept, waiting = _kept(), {question.id for question in due(now)}
    return {"questions": [question._asdict() | {
        "answer": kept.get(question.id, {}).get("answer", ""), "due": question.id in waiting}
        for question in QUESTIONS], "checks": [check._asdict() for check in checks(now)]}

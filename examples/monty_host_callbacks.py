"""Run guest decisions with a host-owned, budgeted callback (no paid API calls).

Install: pip install 'bespokelabs-sandbox[monty]'
Run: python examples/monty_host_callbacks.py
"""

from bespokelabs.sandbox import Sandbox

CODE = """
def decide(trace, ask):
    for chunk in trace.split("\\n\\n"):
        probabilities = ask(chunk, {"failure": "Does this show a failure?"})
        if probabilities["failure"] > 0.7:
            confirmation = ask(trace, {"confirmed": "Is the failure supported in context?"})
            return "yes" if confirmation["confirmed"] > 0.6 else "no"
    return "no"

print(decide("Started normally\\n\\nFailure: assertion failed", ask))
"""


class FakeModel:
    """An application-owned callback with a deterministic result and call budget."""

    def __init__(self, max_calls: int) -> None:
        self.remaining = max_calls

    def ask(self, trace: str, questions: dict[str, str]) -> dict[str, float]:
        # Validate inputs before doing host work. A real implementation can keep
        # credentials and its model client here, and must set client timeouts.
        if not isinstance(trace, str) or len(trace) > 10_000:
            raise ValueError(
                "trace must be a string of at most 10,000 characters"
            )
        if not isinstance(questions, dict) or not all(
            isinstance(k, str) and isinstance(v, str)
            for k, v in questions.items()
        ):
            raise ValueError("questions must map strings to strings")
        if self.remaining <= 0:
            raise ValueError("model call budget exhausted")
        self.remaining -= 1
        probability = 0.9 if "failure" in trace.lower() else 0.1
        return dict.fromkeys(questions, probability)


def main() -> None:
    model = FakeModel(max_calls=3)
    with Sandbox("monty") as sandbox:
        result = sandbox.execute_code(
            CODE, external_functions={"ask": model.ask}
        )
        if result.exit_code:
            raise RuntimeError(result.stderr)
        print(result.stdout, end="")
        print(f"Host calls used: {3 - model.remaining}")


if __name__ == "__main__":
    main()

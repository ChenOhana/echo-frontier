"""The model that the tests use: the one you connected, as in a real scan.

No test invents a model's answer. To test how a fault is handled, a test damages a real
answer (`change`), says that items were left out of it (`dropped`), or raises an error
instead of asking (`failures`, by request number).
"""

from echo_frontier.config import LLMSettings
from echo_frontier.connect import check_connection
from echo_frontier.llm import Completion, create_provider

_answers = {}  # one question is asked only once in a test run, to spare your usage limit


def load_settings():
    settings = LLMSettings()
    check_connection(settings)
    return settings


class LiveModel:
    def __init__(self, settings, model, change=None, failures=None, dropped=()):
        self.settings, self.model = settings, model
        self.change, self.failures, self.dropped = change, failures or {}, dropped
        self.prompts = []

    def complete(self, system, user, schema):
        self.prompts.append(user)
        if error := self.failures.get(len(self.prompts)):
            raise error
        question = (self.model, system, user, schema)
        if question not in _answers:
            _answers[question] = create_provider(self.settings, self.model).complete(system, user, schema)
        answer = _answers[question]
        value = answer.value.model_copy(deep=True)
        if self.change:
            self.change(value)
        return Completion(value, answer.model, self.dropped)

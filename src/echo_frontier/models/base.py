from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

Score = Annotated[float, Field(ge=0, le=100)]


class FrozenModel(BaseModel):
    """Immutable base, so no stage can alter what an earlier stage recorded."""

    model_config = ConfigDict(frozen=True, extra="forbid")

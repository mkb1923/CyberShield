import base64
import hmac
import sqlalchemy as sa

factors = sa.Table(
    "factors",
    sa.MetaData(),
    sa.Column("uid", sa.String, primary_key=True),
    sa.Column("seed", sa.String, nullable=False),
    sa.Column("last", sa.BigInteger, nullable=False),
)


def code_at(seed, step):
    h = hmac.digest(base64.b32decode(seed), step.to_bytes(8, "big"), "sha1")
    i = h[-1] & 15
    return f"{(int.from_bytes(h[i : i + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"

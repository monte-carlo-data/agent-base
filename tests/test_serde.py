import base64
import gzip
import io
import json
from datetime import datetime
from unittest import TestCase

from apollo.common.agent.constants import (
    ATTRIBUTE_NAME_TYPE,
    ATTRIBUTE_NAME_DATA,
    ATTRIBUTE_VALUE_TYPE_STREAMING_BODY,
)
from botocore.response import StreamingBody

from apollo.common.agent.serde import (
    AgentSerializer,
    encode_streaming_body_gzip_base64,
)


class SerdeTests(TestCase):
    def test_datetime_serialization(self):
        value = datetime.now()
        result = AgentSerializer.serialize(value)
        self.assertTrue(isinstance(result, dict))
        self.assertEqual(result.get(ATTRIBUTE_NAME_TYPE), "datetime")
        self.assertTrue(isinstance(result.get(ATTRIBUTE_NAME_DATA), str))

    def test_time_serialization(self):
        value = datetime.now().time()
        result = AgentSerializer.serialize(value)
        self.assertTrue(isinstance(result, dict))
        self.assertEqual(result.get(ATTRIBUTE_NAME_TYPE), "time")
        self.assertTrue(isinstance(result.get(ATTRIBUTE_NAME_DATA), str))

    def test_time_json_serialization(self):
        time_value = datetime.now().time()
        value = {
            "time": time_value,
        }
        str_value = json.dumps(
            {
                "result": value,
            },
            cls=AgentSerializer,
        )
        json_value = json.loads(str_value)
        self.assertTrue(isinstance(json_value, dict))
        self.assertTrue(isinstance(json_value.get("result"), dict))
        self.assertTrue(isinstance(json_value.get("result").get("time"), dict))
        self.assertEqual(
            json_value.get("result").get("time").get(ATTRIBUTE_NAME_TYPE), "time"
        )
        self.assertEqual(
            json_value.get("result").get("time").get(ATTRIBUTE_NAME_DATA),
            time_value.isoformat(),
        )

    def test_streaming_body_gzip_base64(self):
        data = b"streaming body content " * 1000
        body = StreamingBody(io.BytesIO(data), len(data))
        result = encode_streaming_body_gzip_base64(body, chunk_size=100)
        self.assertEqual(data, gzip.decompress(base64.b64decode(result)))

    def test_streaming_body_serialization(self):
        data = b"streaming body content " * 1000
        body = StreamingBody(io.BytesIO(data), len(data))
        result = AgentSerializer.serialize(body)
        self.assertEqual(
            result.get(ATTRIBUTE_NAME_TYPE), ATTRIBUTE_VALUE_TYPE_STREAMING_BODY
        )
        decoded = gzip.decompress(base64.b64decode(result.get(ATTRIBUTE_NAME_DATA)))
        self.assertEqual(data, decoded)

    def test_streaming_body_gzip_base64_rejects_other_types(self):
        with self.assertRaises(TypeError):
            encode_streaming_body_gzip_base64(io.BytesIO(b"data"))  # type: ignore

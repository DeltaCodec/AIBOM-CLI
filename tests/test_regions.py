"""The region of an AI service, when the code writes it."""
import pytest

from aibom.scanner.llm_apis import scan_llm_apis
from aibom.scanner.regions import place_of, written_region


@pytest.mark.parametrize("region,place", [
    ("sa-east-1", "BR"), ("southamerica-east1", "BR"), ("us-east-1", "US"), ("us-central1", "US"), ("eu-central-1", "DE"), ("eu", "EU"),
    ("global", "global"), ("apac", "global"), ("moon-1", None), (None, None),
])
def test_place(region, place):
    assert place_of(region) == place


@pytest.mark.parametrize("provider,model,text,region", [
    ("AWS (Bedrock)", None, "boto3.client('bedrock-runtime', region_name=os.getenv('AWS_REGION', 'sa-east-1'))", "sa-east-1"),
    ("AWS (Bedrock)", "us.anthropic.claude-3", "region = 'sa-east-1'", "us"),                 # routed among the regions of the US
    ("AWS (Bedrock)", None, "regions = ['us-east-1', 'eu-west-1']", None),                    # a list of options is not a choice
    ("Google", None, "vertexai.init(location='southamerica-east1')", "southamerica-east1"),
    ("Google", None, "genai.Client(vertexai=True, location='global')", "global"),
    ("Google", None, "bucket = 'us-central1'", None),                                         # the region of something else
    ("Google", None, "vertexai: location = isVideo ? 'us-central1' : 'global'", None),
    ("Google", None, "vertex `https://${location}-aiplatform.googleapis.com` 'global'", None),
    ("OpenAI", None, "base_url='https://eu.api.openai.com/v1'", "eu"),
    ("OpenAI", None, "base_url='https://api.openai.com/v1'", None),
])
def test_written_region(provider, model, text, region):
    assert written_region(provider, model, text) == region


def test_region_of_a_call(tmp_path):
    (tmp_path / "a.py").write_text("import vertexai\nfrom vertexai.generative_models import GenerativeModel\nvertexai.init(location='southamerica-east1')\n"
                                   "def ask(text):\n    GenerativeModel('gemini-2.0-flash').generate_content(text)\n")
    call = scan_llm_apis(str(tmp_path), [])[0].to_dict()
    assert (call["provider"], call["region"], call["regionCountry"]) == ("Google", "southamerica-east1", "BR")


def test_region_in_a_settings_file(tmp_path):
    (tmp_path / "config.py").write_text("BEDROCK_REGION = 'sa-east-1'\n")
    (tmp_path / "a.py").write_text("import boto3\nfrom config import BEDROCK_REGION\nclient = boto3.client('bedrock-runtime')\n"
                                   "def ask(text):\n    client.converse(modelId='amazon.nova-lite-v1:0', messages=[text])\n")
    assert scan_llm_apis(str(tmp_path), [])[0].region == "sa-east-1"
    (tmp_path / "other.py").write_text("OTHER_BEDROCK = 'us-east-1'\n")
    assert scan_llm_apis(str(tmp_path), [])[0].region is None            # two: the code does not say which

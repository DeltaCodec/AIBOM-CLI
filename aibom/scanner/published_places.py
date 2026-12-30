"""Where each AI company says it processes what it receives when the code chooses no region.

Written by hand from the companies' own pages, read on the date of each entry. A page can change, so the link
and the date go along with every answer. A company whose page says nothing, or that was not looked up, says so:
nothing here is guessed from the country of the company.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Optional

FIXED, ANYWHERE, CHOICE, SILENT = "fixed", "anywhere", "choice", "silent"
_READ = "2026-12-30"


@dataclass(frozen=True)
class Published:
    kind: str                            # FIXED in `processed`; ANYWHERE the company works; CHOICE of the account or address; SILENT
    url: str
    processed: Optional[str] = None      # country, for FIXED
    stored: Optional[str] = None         # country, "global", or None when the page does not say
    note: tuple[str, str] = ("", "")     # Portuguese, English
    until: Optional[str] = None          # last day of FIXED, when the company announced one
    read: str = _READ

    def kind_on(self, day: date) -> str:
        return ANYWHERE if self.until and day.isoformat() > self.until else self.kind


PUBLISHED: dict[str, Published] = {
    "OpenAI": Published(CHOICE, "https://developers.openai.com/api/docs/guides/data-residency", note=(
        "A região é escolhida no projeto da conta ou no endereço, como eu.api.openai.com.",
        "The region is chosen in the project of the account or in the address, like eu.api.openai.com.")),
    "Anthropic": Published(ANYWHERE, "https://platform.claude.com/docs/en/manage-claude/data-residency", stored="US", note=(
        "Só inference_geo com o valor us prende o processamento aos Estados Unidos.",
        "Only inference_geo set to us keeps the processing in the United States.")),
    "Google": Published(CHOICE, "https://aistudio.google.com/docs/terms", stored="global", note=(
        "Na Vertex AI, a região vem do endereço: o global pode usar qualquer lugar do mundo.",
        "On Vertex AI the region comes from the address: the global one may use any place in the world.")),
    "AWS (Bedrock)": Published(CHOICE, "https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html", note=(
        "Depende da região da conta. Modelos com perfil global. podem usar qualquer região comercial.",
        "It depends on the region of the account. Models with a global. profile may use any commercial region.")),
    "Microsoft (Azure OpenAI)": Published(
        CHOICE, "https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/deployment-types", note=(
            "Depende do tipo de implantação: a Global pode processar em qualquer lugar onde o modelo existe.",
            "It depends on the deployment type: Global may process anywhere the model is deployed.")),
    "Mistral AI": Published(ANYWHERE, "https://docs.mistral.ai/inference/regional-inference", note=(
        "Só api.eu.mistral.ai e api.us.mistral.ai prendem à região.", "Only api.eu.mistral.ai and api.us.mistral.ai keep to a region.")),
    "xAI": Published(ANYWHERE, "https://docs.x.ai/developers/advanced-api-usage/regions"),
    "Together AI": Published(ANYWHERE, "https://docs.together.ai/docs/serverless/geo-specific-inference"),
    "Fireworks AI": Published(ANYWHERE, "https://docs.fireworks.ai/deployments/regions"),
    "OpenRouter": Published(CHOICE, "https://openrouter.ai/docs/guides/features/in-region-routing", note=(
        "Ela repassa a outras empresas. Só eu.openrouter.ai e us.openrouter.ai prendem à região.",
        "It passes the request to other companies. Only eu.openrouter.ai and us.openrouter.ai keep to a region.")),
    "Hugging Face": Published(CHOICE, "https://huggingface.co/docs/inference-providers/security", note=(
        "Ela repassa a outras empresas, e vale a política de cada uma.",
        "It passes the request to other companies, and the policy of each one applies.")),
    "Alibaba (Qwen)": Published(CHOICE, "https://www.alibabacloud.com/help/en/model-studio/regions", note=(
        "O endereço define onde guarda. O processamento segue o modo de implantação e pode ser em outra região.",
        "The address sets where it stores. The processing follows the deployment scope and may be in another region.")),
    "Maritaca AI": Published(CHOICE, "https://www.maritaca.ai/en/blog/inferencia-no-brasil/", note=(
        "Só os modelos terminados em -br-sp garantem o processamento no Brasil.",
        "Only the models ending in -br-sp are promised to run in Brazil.")),
    "Zhipu AI": Published(CHOICE, "https://docs.z.ai/legal-agreement/privacy-policy", note=(
        "A api.z.ai processa em geral em Singapura. Isso não vale para a open.bigmodel.cn, que não foi conferida.",
        "api.z.ai generally processes in Singapore. That does not cover open.bigmodel.cn, which was not looked up.")),
    "Cohere": Published(FIXED, "https://trustcenter.cohere.com/", "US"),
    "AssemblyAI": Published(FIXED, "https://www.assemblyai.com/docs/pre-recorded-audio/select-the-region", "US", "US"),
    "Deepgram": Published(FIXED, "https://developers.deepgram.com/reference/regional-endpoints", "US", until="2027-01-31", note=(
        "Só api.us.deepgram.com e os outros endereços regionais garantem o lugar. O comum pode mudar depois de 31/01/2027.",
        "Only api.us.deepgram.com and the other regional addresses promise the place. The common one may change after 2027-01-31.")),
    "DeepSeek": Published(FIXED, "https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html", "CN", "CN", note=(
        "A política não cobre os dados dos usuários de quem usa a API.", "The policy does not cover the data of the users of those who use the API.")),
    "Stability AI": Published(FIXED, "https://stability.ai/privacy-policy", "US"),
    "Groq": Published(SILENT, "https://console.groq.com/docs/your-data", stored="US"),
    "ElevenLabs": Published(SILENT, "https://elevenlabs.io/docs/overview/administration/data-residency", stored="US", note=(
        "Mesmo com região contratada, o processamento pode ocorrer fora dela.", "Even with a region in the contract, the processing may happen outside it.")),
    "Perplexity": Published(SILENT, "https://docs.perplexity.ai/docs/resources/privacy-security"),
    "Moonshot AI": Published(SILENT, "https://platform.kimi.ai/docs/agreement/userprivacy"),
    "DeepInfra": Published(SILENT, "https://docs.deepinfra.com/account/data-privacy"),
    "Cloudflare (Workers AI)": Published(SILENT, "https://developers.cloudflare.com/workers-ai/platform/data-usage/"),
    "Replicate": Published(SILENT, "https://replicate.com/privacy"),
    "Voyage AI": Published(SILENT, "https://docs.voyageai.com/docs/faq"),
    "Cerebras": Published(SILENT, "https://www.cerebras.ai/privacy-policy"),
    "fal": Published(SILENT, "https://fal.ai/legal/privacy-policy"),
}
# Known companies whose official page could not be read yet
NOT_READ = frozenset({"SiliconFlow", "ByteDance (Doubao)", "iFlytek (Spark)", "MiniMax", "Baidu (Qianfan)", "Tencent (Hunyuan)", "NVIDIA", "Dify"})

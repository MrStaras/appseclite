import base64
import html
import re
import urllib.parse
import json


BASE64_TEXT_PATTERN = re.compile(r"^[A-Za-z0-9+/]{12,}={0,2}$")


def try_decode_base64(input_text: str) -> str:
    stripped_text = input_text.strip()

    if len(stripped_text) % 4 != 0 or not BASE64_TEXT_PATTERN.match(stripped_text):
        return input_text

    try:
        decoded_bytes = base64.b64decode(stripped_text, validate=True)
        decoded_text = decoded_bytes.decode("utf-8")
        if decoded_text.isprintable():
            return decoded_text
    except Exception:
        pass

    return input_text


def normalize_value(raw_text: str, max_decoding_rounds: int = 3) -> str:
    current_text = str(raw_text)

    for round_number in range(max_decoding_rounds):
        previous_text = current_text
        current_text = urllib.parse.unquote_plus(current_text) # Decodes URL % codes and + spaces (e.g. %27 -> ')
        current_text = html.unescape(current_text)             # Decodes HTML entities (e.g. &#x3c; -> <)
        current_text = try_decode_base64(current_text)         # Decodes Base64 scrambled text (e.g. MSd8...== -> 1'||'1'='1)

        if current_text == previous_text:
            break

    return current_text.strip()

def extract_query_params(query_params: dict) -> list[tuple[str, str]]:
    cleaned_params = []
    for param_name, raw_value in query_params.items():
        clean_value = normalize_value(raw_value)
        cleaned_params.append((param_name, clean_value))
    return cleaned_params

def extract_json_fields(json_text: str) -> list[tuple[str, str]]:
    parsed_dict = json.loads(json_text)
    cleaned_fields = []
    for field_name, raw_value in parsed_dict.items():
        clean_value = normalize_value(raw_value)
        cleaned_fields.append((field_name, clean_value))
    return cleaned_fields




if __name__ == "__main__":
    sample_json = '{"author": "test_user", "comment": "%3Cscript%3Ealert(1)%3C/script%3E"}'
    print(extract_json_fields(sample_json))


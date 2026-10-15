from utils.shared.ai_backends.openai_compat_backend import OpenAICompatBackend


def test_to_chat_messages_converts_tool_use_and_tool_result_blocks():
    history = [
        {"role": "user", "content": "scan example.com"},
        {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "Let me check DNS."},
                {"type": "tool_use", "id": "call_1", "name": "dns_resolve", "input": {"hostname": "example.com"}},
            ],
        },
        {
            "role": "user",
            "content": [
                {"type": "tool_result", "tool_use_id": "call_1", "content": "93.184.216.34"},
            ],
        },
    ]

    converted = OpenAICompatBackend._to_chat_messages(history)

    assert converted[0] == {"role": "user", "content": "scan example.com"}

    assistant_msg = converted[1]
    assert assistant_msg["role"] == "assistant"
    assert assistant_msg["content"] == "Let me check DNS."
    assert assistant_msg["tool_calls"] == [
        {
            "id": "call_1",
            "type": "function",
            "function": {"name": "dns_resolve", "arguments": '{"hostname": "example.com"}'},
        }
    ]

    tool_msg = converted[2]
    assert tool_msg == {"role": "tool", "tool_call_id": "call_1", "content": "93.184.216.34"}


def test_to_chat_messages_passes_through_plain_string_content():
    history = [{"role": "user", "content": "hello"}]
    assert OpenAICompatBackend._to_chat_messages(history) == [{"role": "user", "content": "hello"}]

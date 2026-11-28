import os
import json
from dotenv import load_dotenv
from google import genai
from google.genai import types

# Loading secret variables from a .env file into system memory
load_dotenv()

def analyze_threats_with_ai(suspicious_ips):
    
    # 1. If there are no suspicious addresses, there is no need to connect to the internet or consume the API.
    if not suspicious_ips:
        return {}

    # 2. Reading the API key securely from environment variables
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise ValueError("GEMINI_API_KEY not found. Please check your .env file.")

    # 3. Creating a Gemini connection client
    client = genai.Client(api_key=api_key)

    # 4. Converting a Python dictionary into a readable JSON string to send to the model
    logs_json = json.dumps(suspicious_ips, indent=2)

    # 5. Prompt Engineering: Defining the model’s role and the format of its output with precision
    prompt = f"""
    You are a Senior SOC (Security Operations Center) Analyst.
    Analyze the following suspicious SSH failed login attempts detected from a Linux server log:

    {logs_json}

    For EACH attacker IP address in the data, return a JSON object where the key is the IP address,
    and the value is an object with these exact 4 keys:
    - "attack_type": Short name of the attack (e.g., "SSH Brute Force", "Targeted Root Attack").
    - "severity": One of "Low", "Medium", "High", or "Critical".
    - "analysis": A concise 1-2 sentence explanation of why this behavior is dangerous (mention speed/timeframe and targeted usernames).
    - "recommended_command": A single ready-to-use Linux firewall command to block this IP (using ufw, e.g., "sudo ufw deny from <IP>").
    """

    # 6. Sending the request while handling potential errors (such as an internet disconnection)
    try:
        response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json"
            )
        )
        # 7. Converting the text received from Gemini (JSON string) into an actual Python dictionary
        ai_report = json.loads(response.text)
        return ai_report

    except Exception as e:
        print(f"[ERROR] Failed to get AI analysis: {e}")
        return {}
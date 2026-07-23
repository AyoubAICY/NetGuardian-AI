import json
import subprocess
from time import sleep

import langchain
from langchain.chains import LLMChain
from langchain.prompts import PromptTemplate
from langchain_huggingface import HuggingFaceEndpoint

from cryptography.fernet import Fernet, InvalidToken
from django.apps import apps
from django.core.cache import cache

from .models import Snapshot
from .secrets import get_decision_snapshot_encryption_key
from gardianIA.worker import start_network_guardian

def decrypt_snapshot_value(encrypted_value):
    encryption_key = get_decision_snapshot_encryption_key()
    if not encryption_key:
        raise ValueError("Decision snapshot encryption key is not configured.")

    try:
        plaintext = Fernet(encryption_key.encode("utf-8")).decrypt(
            encrypted_value.encode("utf-8")
        )
    except InvalidToken as exc:
        raise ValueError("Snapshot value could not be decrypted.") from exc

    return json.loads(plaintext.decode("utf-8"))


def _get_active_whatsapp_user():
    UserProfile = apps.get_model("dashboard_api", "UserProfile")
    user_id = cache.get("network_guardian:worker:user_id")
    if user_id is not None:
        try:
            return UserProfile.objects.get(pk=user_id)
        except UserProfile.DoesNotExist:
            pass
    return UserProfile.objects.order_by("-created_at").first()


def make_decision(incidence):
    risk_score = float(incidence.get("risk_score", 0.0))
    user = _get_active_whatsapp_user()

    if risk_score >= 0.8 and user and user.raw_phone:
        try:
            import pywhatkit

            text=(
                    f"Hello, the system has detected a high risk of {risk_score:.1f}. "
                    f"Read the explanation: {incidence.get('explanation', 'No explanation provided.')}"
                )

            pywhatkit.sendwhatmsg_instantly(user.raw_phone, text)
            
            sleep(600)
            llm = HuggingFaceEndpoint(
                    repo_id="ZySec-AI/SecurityLLM",
                    task="text-generation",
                    max_new_tokens=512,
                    temperature=0.1,  # Low temperature is recommended for factual cybersecurity tasks
                    do_sample=False
                )
            prompt_template = PromptTemplate(
                input_variables=["risk_score", "explanation"],
                template=(
                    "You are a security analyst that specializes in risk control and defense from cyber attacks inside a Local Area Network (LAN). "
                    "A system has detected a risk score of {risk_score}. "
                    "The explanation for this risk is: {explanation}. "
                    "Please do a detailed analysis of the situation and recommend an action to mitigate the risk. "
                    "This action will be executed by a network guardian system that can take actions such as blocking IP addresses, isolating devices, and other defensive measures. "
                    "Do not provide any code or scripts in your response, only safe and clear actions that are not dangerous for the network or devices."
                )
            )
            llm_chain = LLMChain(llm=llm, prompt=prompt_template)
            action = llm_chain.run(
                risk_score=risk_score,
                explanation=incidence.get("explanation", "No explanation provided."),
            )
                
            if action:
                llm_output = llm.run(f"Please check the action {action} for safety and clarity. If it is safe, return the action to be executed. If it is not safe, return False.")
                if llm_output == False:
                    action = None
                    while not action:
                        action = llm_chain.run(
                                    risk_score=risk_score,
                                    explanation=incidence.get("explanation", "No explanation provided."),
                                )
                        llm_output = llm.run(f"Please check the action {action} for safety and clarity. If it is safe, return the action to be executed. If it is not safe, return False.")
                        if llm_output == False:
                            action = None
                        else:
                            action = llm_output
                            subprocess.run(action, shell=True, check=True)

                else:
                    pass
            


        except Exception:
            pass

    if risk_score >= 0.6 and user and user.raw_phone :
        try:
            import pywhatkit

            text=(
                    f"Hello, the system has detected a high risk of {risk_score:.1f}. "
                    f"Read the explanation: {incidence.get('explanation', 'No explanation provided.')}"
                )
                
            pywhatkit.sendwhatmsg_instantly(user.raw_phone, text)
            
        except Exception:
            pass

    if risk_score >= 0.4 and user and user.raw_phone:
        start_network_guardian(user.raw_phone, interval_seconds=900)

    if risk_score <= 0.2 and user and user.raw_phone:
        pass



def iter_decrypted_snapshots():
    for snapshot in Snapshot.objects.all():
        incidence = {
            "incidence_id": snapshot.incidence_id,
            "risk_score": decrypt_snapshot_value(snapshot.risk_score),
            "explanation": decrypt_snapshot_value(snapshot.explanation),
            "status": snapshot.status,
            "created_at": snapshot.created_at,
        }
        if incidence["risk_score"] is not None:
            make_decision(incidence)

import requests
import json
import ssl
import os
from datetime import datetime, timedelta

import logging

LOGPATH = "./"
LOGNAME = LOGPATH+"pox_schedule.log"
CHALLENGE_END_STATES =  [   "ENDED_SUCCESSFULLY",
                            "ENDED_WITH_PARTIAL_SUCCESS", 
                            "ERROR_NOT_ENOUGH_CHALLENGERS",
                            "ERROR_ENDED_WITH_FAILURE"
                        ]
# Configure the logging
logging.basicConfig(filename=LOGNAME,
                    filemode='a',
                    level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
                    datefmt='%Y-%m-%d %H:%M:%S')
logger = logging.getLogger(__name__)

full_path = os.path.abspath(__file__)
SRC_PATH=os.path.dirname(full_path)+"/"


SSL_CONTEXT                = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
SSL_CONTEXT.check_hostname = True

TIMEOUT_SECS = 120

def create_pre_login_payload(ethereum_address, proof_config, account_config, proof_type):
     return {
            "publicKey": ethereum_address,
            "proof_type": proof_type,
            "walletPublicKey": {
                "ethereum": ethereum_address
            },
            "keyType": account_config["key_type"],
            "role":proof_config["role"],
            "projectName": proof_config["project_name"],
            "claims": {	
                        "bandwidth" : 10
                    }
        }


def get_pre_login_message(session, api_config, proof_type, payload):
    headers = {"Content-Type": "application/json"}

    response = session.post(
                                url     = f"{api_config['api_url']}/{proof_type}/pre-login",
                                data    = json.dumps(payload),
                                headers = headers,
                                verify  = SSL_CONTEXT.check_hostname, 
                                timeout = TIMEOUT_SECS
                            )

    if response.status_code != 200:
        logger.error(f"Pre-login failed with status {response.status_code}: {response.reason}")
        session = None
        return None
    if hasattr(session, 'cookies') and len(session.cookies) > 0:
        logger.debug(f"Pre-login cookies received: {len(session.cookies)} cookies")
        for cookie in session.cookies:
            logger.debug(f"Cookie: {cookie.name}={cookie.value}")
    else:
        logger.warning("No cookies received from pre-login")
    
    return response.json()["result"]["message"]


def login(session,api_config, proof_type,payload):
    try:
        # Debug: Log cookies being sent to login (similar to PowerShell implementation)
        if hasattr(session, "cookies") and len(session.cookies) > 0:
            logger.info(f"Login attempt with {len(session.cookies)} cookies from pre-login")
            for cookie in session.cookies:
                logger.debug(f"Sending cookie: {cookie.name}={cookie.value}")
        else:
            logger.warning("No cookies available for login request")

        # Use explicit cookie header approach
        login_url = f"{api_config['api_url']}/{proof_type}/login"
        logger.info(f"Login URL: {login_url}")
        logger.info(f"Login payload: {json.dumps(payload)}")

        # Get cookies and create explicit Cookie header
        cookie_dict = get_session_cookies_for_login(session)

        if not cookie_dict:
            logger.error("No cookies available for login request")
            return None

        # Create explicit cookie header string
        cookie_string = "; ".join([f"{name}={value}" for name, value in cookie_dict.items()])
        logger.info(f"Using explicit Cookie header: {cookie_string}")

        # Create headers with explicit cookies
        headers = {
            "Content-Type": "application/json",
            "Cookie": cookie_string
        }

        logger.debug("Attempting login with explicit Cookie header...")

        # Make request with explicit headers (NOT using session.post to avoid automatic cookie handling)
        response = requests.post(
                                url     = login_url,
                                data    = json.dumps(payload),
                                headers = headers,
                                verify  = SSL_CONTEXT.check_hostname,
                                timeout = TIMEOUT_SECS
                            )

        logger.info(f"Login response status: {response.status_code}")

        if response.status_code == 200 and response.json()["result"]["success"]:
            logger.info("Login successful")
            return response
        else:
            logger.error(f"Login failed - Status: {response.status_code}, Reason: {response.reason}")
            logger.error(f"Response body: {response.text}")
            session = None
            return None
    except KeyError as ke:
        logger.error(f"Login KeyError: {ke}")
        return None
    except Exception as e:
        logger.error(f"Login exception: {e}")
        return None

def get_provers(session,api_config, proof_type):
    response = session.post(
                                url     = f"{api_config['api_url']}/{proof_type}/provers",
                                data    = json.dumps(
                                    {
                                        "skip": 0 ,
                                        "limit": 10000
                                    }
                                    ),
                                verify  = SSL_CONTEXT.check_hostname,
                                timeout = TIMEOUT_SECS
                            )
    if response.status_code != 200:
        logger.error(response)
        session = None
        return None
    else :
        return response.json()["result"]


def get_user_info(session,api_config, proof_type):
    response = session.post(
                                url     = f"{api_config['api_url']}/{proof_type}/user-info",
                                verify  = SSL_CONTEXT.check_hostname, 
                                timeout = TIMEOUT_SECS
                            )
    if response.status_code != 200:
        logger.error(response)
        session = None
        return None   
    else :
        return response.json()["result"]



def request_challenge(session,api_config, proof_type, prover, challenge_id, challenge_type="NA",challenger_count=1):
    
    def create_request_challenge_payload():
        if proof_type == "pob":
            return {
                    "challenge_id": challenge_id,
                    "prover": prover,
                    "challenge_type": challenge_type
                }
        elif proof_type == "pol":
            return {                                            
                "prover"                : prover,                
                "num_challengers"       : challenger_count        
                }    
        else:
            return Exception("Invalid Proof type")
    
    payload = create_request_challenge_payload()
    
    try:
        response = session.post(
                                url     = f"{api_config['api_url']}/{proof_type}/{api_config['challenge_trigger_end_point']}",  
                                data    = json.dumps(payload),
                                verify  = SSL_CONTEXT.check_hostname, 
                                timeout = TIMEOUT_SECS
                            )
        if response.status_code != 200:
            logger.error(f'Status of challenge trigger for challenge_id: {challenge_id} - {response.text}')
            return None
    except requests.exceptions.RequestException as e:
        logger.error(f'Request failed: {e},  {e.message}')
        return None
    return response.json()


def get_statistics(session,api_config, proof_type):
    response = session.post(
                                url     = f"{api_config['api_url']}/{proof_type}/statistics",
                                verify  = SSL_CONTEXT.check_hostname, 
                                timeout = TIMEOUT_SECS
                            )
    if response.status_code != 200:
        logger.error(response)
        session = None
        return None   
    else :
        return response.json()["result"]

def get_challenge_status(session,api_config, proof_type, challenge_id):

    print(challenge_id)

    payload = {
                    "challenge_id": challenge_id
    }

    response = session.post(
                                url     = f"{api_config['api_url']}/{proof_type}/challenge-status",
                                data    = json.dumps(payload),
                                verify  = SSL_CONTEXT.check_hostname, 
                                timeout = TIMEOUT_SECS
                            )
    if response.status_code != 200:
        logger.error(response.status_code,response.reason)
        return None   
    else :
        return response.json()["result"]

def get_challenger(session,api_config, proof_type,challenger_id):
    response = session.post(
                                url     = f"{api_config['api_url']}/{proof_type}/challenger",
                                json    = { 
                                       "id": challenger_id
                                    }
                                   ,
                                verify  = SSL_CONTEXT.check_hostname, 
                                timeout = TIMEOUT_SECS
                            )
    if response.status_code != 200:
        logger.error(response.reason)
        return None
    else :
        return response.json()["result"]


def has_challenge_ended(session,api_config, proof_type,challenge_id):
    try:
        response = get_challenge_status(session, api_config, proof_type, challenge_id)
        if not response:
            return (True,"FAILED")
        current_state = response["state"]
        has_ended = current_state in CHALLENGE_END_STATES
        return has_ended, current_state
    except Exception as e:
        logger.error(e)
        return (True,"FAILED")
    
def is_alive_yet (last_alive,time_delta):
    if last_alive:
        date_obj = datetime.fromisoformat(last_alive.replace('Z', '+00:00'))
        current_time = datetime.now(date_obj.tzinfo)
        time_difference = current_time - date_obj
        return time_difference < timedelta(minutes=time_delta)
    return False

def get_prover(session,api_config, proof_type,prover_id):
    response = session.post(
                                url     = f"{api_config['api_url']}/{proof_type}/prover",
                                data    = json.dumps(
                                    { 
                                        "id":prover_id
                                    }
                                    ),
                                verify  = SSL_CONTEXT.check_hostname, 
                                timeout = TIMEOUT_SECS
                            )
    if response.status_code != 200:
        logger.error(response)
        session = None
        return None   
    else :
        return response.json()["result"]

def get_session_cookies_for_login(session):
    """
    Extract cookies from session similar to PowerShell implementation
    Filters out cookies with '_remove_' values
    """
    cookie_dict = {}
    if hasattr(session, "cookies") and len(session.cookies) > 0:
        for cookie in session.cookies:
            # Skip cookies with '_remove_' value (similar to PowerShell implementation)
            if cookie.value != "_remove_":
                cookie_dict[cookie.name] = cookie.value
                logger.debug(f"Including cookie: {cookie.name}={cookie.value}")
            else:
                logger.debug(f"Skipping _remove_ cookie: {cookie.name}")
    return cookie_dict

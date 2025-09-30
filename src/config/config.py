import json

DEFAULT_NETWORK = "testnet"

class Config:
    def __init__(self, config_file):
        with open(config_file, 'r') as file:
            self.config = json.load(file)

    def get_api_config(self, network: str = DEFAULT_NETWORK):
        return self.config['api'][network]

    def get_chain_config(self, network: str = DEFAULT_NETWORK):
        return self.config['chain'][network]

    def get_proof_config(self, network = DEFAULT_NETWORK):
        return self.config['proofs'][network]

    def get_account_config(self):
        return self.config['account']
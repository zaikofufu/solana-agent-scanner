use anyhow::Result;
use solana_client::rpc_client::RpcClient;
use solana_sdk::pubkey::Pubkey;
use std::str::FromStr;

pub struct SolanaClient {
    rpc_url: String,
}

impl SolanaClient {
    pub fn new(rpc_url: &str) -> Self {
        Self {
            rpc_url: rpc_url.to_string(),
        }
    }
    
    pub async fn get_program_data(&self, program_id: &str) -> Result<Vec<u8>> {
        let client = RpcClient::new(self.rpc_url.clone());
        let pubkey = Pubkey::from_str(program_id)?;
        
        let account = client.get_account(&pubkey)?;
        Ok(account.data)
    }
    
    pub async fn get_program_accounts(&self, program_id: &str) -> Result<Vec<(Pubkey, Vec<u8>)>> {
        let client = RpcClient::new(self.rpc_url.clone());
        let pubkey = Pubkey::from_str(program_id)?;
        
        let accounts = client.get_program_accounts(&pubkey)?;
        Ok(accounts.into_iter().map(|(key, account)| (key, account.data)).collect())
    }
}

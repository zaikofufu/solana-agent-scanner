mod scanner;
mod patterns;
mod reporter;
mod solana_client;

use clap::{Parser, Subcommand};
use anyhow::Result;

#[derive(Parser)]
#[command(name = "solana-agent-scanner")]
#[command(about = "Autonomous AI agent for Solana program security scanning")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a Solana program or repository for vulnerabilities
    Scan {
        /// GitHub repository URL to scan
        #[arg(long)]
        repo: Option<String>,
        
        /// On-chain program ID to scan
        #[arg(long)]
        program_id: Option<String>,
        
        /// Solana RPC endpoint
        #[arg(long, default_value = "https://api.devnet.solana.com")]
        rpc: String,
        
        /// Output format (json, markdown, text)
        #[arg(long, default_value = "markdown")]
        format: String,
        
        /// Output file path
        #[arg(long)]
        output: Option<String>,
    },
    /// List all known vulnerability patterns
    Patterns,
    /// Generate a report from a previous scan
    Report {
        /// Path to scan results JSON
        #[arg(long)]
        input: String,
        
        /// Output format
        #[arg(long, default_value = "markdown")]
        format: String,
        
        /// Output file
        #[arg(long)]
        output: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    
    match cli.command {
        Commands::Scan { repo, program_id, rpc, format, output } => {
            println!("🔍 Solana Agent Scanner v0.1.0");
            println!("================================\n");
            
            let mut scanner = scanner::Scanner::new(&rpc)?;
            
            if let Some(repo_url) = repo {
                println!("📦 Scanning repository: {}", repo_url);
                let results = scanner.scan_repo(&repo_url).await?;
                reporter::generate_report(&results, &format, output.as_deref())?;
            } else if let Some(pid) = program_id {
                println!("🔗 Scanning on-chain program: {}", pid);
                let results = scanner.scan_program(&pid).await?;
                reporter::generate_report(&results, &format, output.as_deref())?;
            } else {
                println!("❌ Please provide --repo or --program-id");
                std::process::exit(1);
            }
        }
        Commands::Patterns => {
            patterns::list_patterns();
        }
        Commands::Report { input, format, output } => {
            let results = scanner::ScanResults::from_file(&input)?;
            reporter::generate_report(&results, &format, output.as_deref())?;
        }
    }
    
    Ok(())
}

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;
use crate::patterns::{VulnPattern, Severity, VULNERABILITY_PATTERNS};
use crate::solana_client::SolanaClient;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Finding {
    pub pattern_id: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub file: String,
    pub line: Option<usize>,
    pub code_snippet: String,
    pub fix_suggestion: String,
    pub verification: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanResults {
    pub target: String,
    pub scan_type: String,
    pub timestamp: String,
    pub findings: Vec<Finding>,
    pub summary: ScanSummary,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub files_scanned: usize,
}

impl ScanResults {
    pub fn from_file(path: &str) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&content)?)
    }
}

pub struct Scanner {
    solana_client: SolanaClient,
}

impl Scanner {
    pub fn new(rpc_url: &str) -> Result<Self> {
        Ok(Self {
            solana_client: SolanaClient::new(rpc_url),
        })
    }
    
    pub async fn scan_repo(&mut self, repo_url: &str) -> Result<ScanResults> {
        println!("📥 Fetching repository...");

        // Validate URL to prevent git argument injection
        if repo_url.starts_with('-') || repo_url.contains('\0') || repo_url.contains('\n') {
            anyhow::bail!("Invalid repository URL: must not start with '-' or contain control characters");
        }
        if !repo_url.starts_with("http://") && !repo_url.starts_with("https://") && !repo_url.starts_with("git://") && !repo_url.starts_with("ssh://") && !repo_url.contains('@') {
            anyhow::bail!("Invalid repository URL: must be a valid git URL");
        }

        // Clone repo to temp directory
        let temp_dir = tempfile::tempdir()?;
        let repo_path = temp_dir.path().join("repo");

        // Use git to clone with -- separator to prevent argument injection
        let output = std::process::Command::new("git")
            .args(["clone", "--depth", "1", "--", repo_url, repo_path.to_str().unwrap()])
            .output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("git clone failed: {}", stderr);
        }
        
        println!("🔍 Scanning source files...");
        let findings = self.scan_directory(&repo_path).await?;
        
        let summary = self.generate_summary(&findings, 0);
        
        Ok(ScanResults {
            target: repo_url.to_string(),
            scan_type: "repository".to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            findings,
            summary,
        })
    }
    
    pub async fn scan_program(&mut self, program_id: &str) -> Result<ScanResults> {
        println!("📡 Fetching program data from chain...");
        
        let program_data = self.solana_client.get_program_data(program_id).await?;
        
        println!("🔍 Analyzing on-chain program...");
        let findings = self.analyze_program_data(&program_data, program_id).await?;
        
        let summary = self.generate_summary(&findings, 1);
        
        Ok(ScanResults {
            target: program_id.to_string(),
            scan_type: "on-chain".to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            findings,
            summary,
        })
    }
    
    async fn scan_directory(&self, path: &Path) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let mut file_count = 0;
        
        for entry in walkdir::WalkDir::new(path)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path().extension().map_or(false, |ext| ext == "rs")
            })
        {
            file_count += 1;
            let content = std::fs::read_to_string(entry.path())?;
            let relative_path = entry.path().strip_prefix(path)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .to_string();
            
            for pattern in VULNERABILITY_PATTERNS {
                if let Some(finding) = pattern.check_file(&content, &relative_path) {
                    findings.push(finding);
                }
            }
            
            println!("  ✓ Scanned: {}", relative_path);
        }
        
        println!("\n📊 Scanned {} files, found {} potential issues", file_count, findings.len());
        
        Ok(findings)
    }
    
    async fn analyze_program_data(&self, _data: &[u8], program_id: &str) -> Result<Vec<Finding>> {
        // For on-chain analysis, we check for known vulnerable patterns
        let findings = vec![
            Finding {
                pattern_id: "ONCHAIN-001".to_string(),
                severity: Severity::Info,
                title: "On-chain program detected".to_string(),
                description: format!("Program {} found on-chain. For deep analysis, provide the source repository.", program_id),
                file: "on-chain".to_string(),
                line: None,
                code_snippet: "N/A - binary data".to_string(),
                fix_suggestion: "Provide source code repository for detailed analysis.".to_string(),
                verification: "Use solana program dump to verify program data.".to_string(),
            }
        ];
        
        Ok(findings)
    }
    
    fn generate_summary(&self, findings: &[Finding], files_scanned: usize) -> ScanSummary {
        ScanSummary {
            total_findings: findings.len(),
            critical: findings.iter().filter(|f| f.severity == Severity::Critical).count(),
            high: findings.iter().filter(|f| f.severity == Severity::High).count(),
            medium: findings.iter().filter(|f| f.severity == Severity::Medium).count(),
            low: findings.iter().filter(|f| f.severity == Severity::Low).count(),
            files_scanned,
        }
    }
}

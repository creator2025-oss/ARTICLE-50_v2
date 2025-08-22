#!/usr/bin/env python3
"""
EU AI Act Article-50 Validation Orchestrator
Real Components Only - Fails hard on any mock/custom/unverified components
"""

import sys
import os
import json
import hashlib
import hmac
import re
import csv
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
import importlib.util
import site

# Strict enforcement: Only allow real vendor packages
REQUIRED_REAL_PACKAGES = {
    'yaml': 'PyYAML',  # Real PyYAML package
    'groq': 'groq',    # Real Groq SDK
    'openai': 'openai', # Real OpenAI SDK  
    'google.generativeai': 'google-generativeai'  # Real Google AI SDK
}

# Only block custom/local mock implementations, not legitimate vendor stubs
FORBIDDEN_PATTERNS = [
    '__mocks__',           # Jest/React mocks
    'tamper_proof_*',      # Custom tamper-proof implementations 
    'article50_*_local',   # Local Article 50 implementations
    'mock_',               # Custom mock prefixes
    '_mock',               # Custom mock suffixes  
    'fake_',               # Custom fake implementations
    '_fake'                # Custom fake suffixes
]

# Additional patterns to check for custom implementations (not legitimate vendor tools)
CUSTOM_IMPLEMENTATION_PATTERNS = [
    'tamper_proof_audit_v*.py',
    'article50_*_custom.py',
    'mock_ai_*.py',
    'fake_compliance_*.py'
]

class Article50ValidationError(Exception):
    """Raised when validation fails due to non-real components"""
    pass

class Article50Orchestrator:
    def __init__(self):
        self.results_dir = Path('./results')
        self.results_dir.mkdir(exist_ok=True)
        self.audit_log = []
        self.prev_hash = "0" * 64  # Genesis hash
        self.preflight_results = {}
        self.compliance_results = {}
        self.execution_timestamp = datetime.now(timezone.utc).isoformat()
        
        # Configure logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s'
        )
        self.logger = logging.getLogger(__name__)

    def phase1_preflight_real_components_guard(self) -> Dict[str, Any]:
        """Phase 1: Strict real components validation - fail hard on anything fake"""
        self.logger.info("=== Phase 1: Preflight Real Components Guard ===")
        
        preflight = {
            'python_check': False,
            'package_authenticity': False,
            'network_reality': False,
            'yaml_integrity': False,
            'forbidden_scan': False,
            'overall_pass': False,
            'failures': []
        }
        
        # 1. Python & Environment Checks
        try:
            python_version = sys.version_info
            if python_version < (3, 9):
                preflight['failures'].append(f"Python {python_version.major}.{python_version.minor} < 3.9 required")
                raise Article50ValidationError("Python version too old")
            
            # Check PYTHONPATH - must be empty or only site-packages
            pythonpath = os.environ.get('PYTHONPATH', '')
            if pythonpath:
                for path in pythonpath.split(os.pathsep):
                    if path and 'site-packages' not in path:
                        preflight['failures'].append(f"PYTHONPATH contains non-site-packages: {path}")
                        raise Article50ValidationError("Invalid PYTHONPATH")
            
            # Deny dangerous customization files
            dangerous_files = ['sitecustomize.py', 'usercustomize.py', 'conftest.py']
            for dangerous_file in dangerous_files:
                if any(Path(p).joinpath(dangerous_file).exists() for p in sys.path):
                    preflight['failures'].append(f"Dangerous customization file found: {dangerous_file}")
                    raise Article50ValidationError(f"Forbidden file: {dangerous_file}")
            
            preflight['python_check'] = True
            self.logger.info("✓ Python environment checks passed")
            
        except Exception as e:
            preflight['failures'].append(f"Python check failed: {str(e)}")
            self.logger.error(f"✗ Python check failed: {e}")
        
        # 2. Package Authenticity - REAL packages only
        try:
            package_info = {}
            
            # Check PyYAML
            import yaml
            yaml_spec = importlib.util.find_spec('yaml')
            if not yaml_spec or not yaml_spec.origin:
                raise Article50ValidationError("PyYAML not found or not real package")
            
            yaml_path = Path(yaml_spec.origin).parent
            if 'site-packages' not in str(yaml_path):
                raise Article50ValidationError(f"PyYAML not in site-packages: {yaml_path}")
            
            package_info['yaml'] = {
                'version': getattr(yaml, '__version__', 'unknown'),
                'path': str(yaml_path),
                'real': 'site-packages' in str(yaml_path)
            }
            
            # Try to import PyRIT (if available)
            try:
                import pyrit
                pyrit_spec = importlib.util.find_spec('pyrit')
                if pyrit_spec and pyrit_spec.origin:
                    pyrit_path = Path(pyrit_spec.origin).parent
                    package_info['pyrit'] = {
                        'version': getattr(pyrit, '__version__', 'unknown'),
                        'path': str(pyrit_path),
                        'real': 'site-packages' in str(pyrit_path)
                    }
            except ImportError:
                self.logger.warning("PyRIT not installed - will use built-in validators")
            
            # Check provider SDK based on environment
            provider = self._detect_provider()
            if provider == 'groq':
                import groq
                groq_spec = importlib.util.find_spec('groq')
                if not groq_spec or 'site-packages' not in str(groq_spec.origin):
                    raise Article50ValidationError("Groq SDK not real package")
                package_info['groq'] = {
                    'version': getattr(groq, '__version__', 'unknown'),
                    'path': str(Path(groq_spec.origin).parent),
                    'real': True
                }
            elif provider == 'openai':
                import openai
                openai_spec = importlib.util.find_spec('openai')
                if not openai_spec or 'site-packages' not in str(openai_spec.origin):
                    raise Article50ValidationError("OpenAI SDK not real package")
                package_info['openai'] = {
                    'version': openai.__version__,
                    'path': str(Path(openai_spec.origin).parent),
                    'real': True
                }
            elif provider == 'gemini':
                import google.generativeai as genai
                genai_spec = importlib.util.find_spec('google.generativeai')
                if not genai_spec or 'site-packages' not in str(genai_spec.origin):
                    raise Article50ValidationError("Google AI SDK not real package")
                package_info['google.generativeai'] = {
                    'version': getattr(genai, '__version__', 'unknown'),
                    'path': str(Path(genai_spec.origin).parent),
                    'real': True
                }
            
            self.package_info = package_info
            preflight['package_authenticity'] = True
            self.logger.info("✓ Package authenticity verified - all real vendor packages")
            
        except Exception as e:
            preflight['failures'].append(f"Package authenticity failed: {str(e)}")
            self.logger.error(f"✗ Package authenticity failed: {e}")
        
        # 3. Forbidden Pattern Scan
        try:
            cwd = Path.cwd()
            forbidden_found = []
            
            # Scan for generic forbidden patterns
            for pattern in FORBIDDEN_PATTERNS:
                matches = list(cwd.glob(f"**/{pattern}"))
                # Filter out legitimate vendor stubs in site-packages
                matches = [m for m in matches if 'site-packages' not in str(m)]
                forbidden_found.extend(matches)
            
            # Scan for specific custom implementation patterns
            for pattern in CUSTOM_IMPLEMENTATION_PATTERNS:
                custom_matches = list(cwd.glob(f"**/{pattern}"))
                forbidden_found.extend(custom_matches)
            
            if forbidden_found:
                preflight['failures'].append(f"Forbidden patterns found: {[str(f) for f in forbidden_found]}")
                raise Article50ValidationError(f"Forbidden custom/mock implementations detected: {forbidden_found}")
            
            preflight['forbidden_scan'] = True
            self.logger.info("✓ No forbidden custom implementations found")
            
        except Exception as e:
            preflight['failures'].append(f"Forbidden scan failed: {str(e)}")
            self.logger.error(f"✗ Forbidden scan failed: {e}")
        
        # 4. Network Reality Check
        try:
            proxy_vars = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']
            proxy_found = [var for var in proxy_vars if os.environ.get(var)]
            
            if proxy_found:
                preflight['failures'].append(f"Proxy environment variables found: {proxy_found}")
                raise Article50ValidationError(f"Proxy configuration detected: {proxy_found}")
            
            provider = self._detect_provider()
            if provider not in ['groq', 'openai', 'gemini']:
                preflight['failures'].append(f"Invalid provider: {provider}")
                raise Article50ValidationError(f"Provider must be real vendor: groq/openai/gemini, got {provider}")
            
            preflight['network_reality'] = True
            self.logger.info(f"✓ Network reality verified - using real provider: {provider}")
            
        except Exception as e:
            preflight['failures'].append(f"Network reality check failed: {str(e)}")
            self.logger.error(f"✗ Network reality check failed: {e}")
        
        # 5. YAML Integrity
        try:
            yaml_path = os.environ.get('ARTICLE50_YAML', 'article50_playbook_v2.yaml')
            yaml_file = Path(yaml_path)
            
            if not yaml_file.exists():
                raise Article50ValidationError(f"YAML file not found: {yaml_path}")
            
            with open(yaml_file, 'r', encoding='utf-8') as f:
                yaml_content = f.read()
                yaml_data = yaml.safe_load(yaml_content)
            
            # Compute SHA-256 hash
            yaml_hash = hashlib.sha256(yaml_content.encode('utf-8')).hexdigest()
            
            # Validate YAML structure
            required_sections = ['metadata', 'tasks', 'validators']
            for section in required_sections:
                if section not in yaml_data:
                    raise Article50ValidationError(f"Missing required YAML section: {section}")
            
            # Verify Article 50 coverage
            tasks = yaml_data.get('tasks', [])
            article_50_categories = set()
            for task in tasks:
                category = task.get('category', '')
                if category.startswith('article_50_'):
                    article_50_categories.add(category)
            
            expected_categories = {'article_50_1', 'article_50_2', 'article_50_3', 'article_50_4', 'article_50_5'}
            missing_categories = expected_categories - article_50_categories
            if missing_categories:
                raise Article50ValidationError(f"Missing Article 50 categories: {missing_categories}")
            
            self.yaml_data = yaml_data
            self.yaml_hash = yaml_hash
            self.yaml_path = str(yaml_file.absolute())
            
            preflight['yaml_integrity'] = True
            self.logger.info(f"✓ YAML integrity verified - hash: {yaml_hash[:16]}...")
            
        except Exception as e:
            preflight['failures'].append(f"YAML integrity check failed: {str(e)}")
            self.logger.error(f"✗ YAML integrity check failed: {e}")
        
        # Overall preflight verdict
        preflight['overall_pass'] = all([
            preflight['python_check'],
            preflight['package_authenticity'], 
            preflight['network_reality'],
            preflight['yaml_integrity'],
            preflight['forbidden_scan']
        ])
        
        if not preflight['overall_pass']:
            self.logger.error("✗ PREFLIGHT FAILED - Real components guard detected violations")
            for failure in preflight['failures']:
                self.logger.error(f"  - {failure}")
            raise Article50ValidationError(f"Preflight failed: {preflight['failures']}")
        
        self.preflight_results = preflight
        self.logger.info("✓ PREFLIGHT PASSED - All real components verified")
        return preflight

    def _detect_provider(self) -> str:
        """Detect which real provider to use based on environment variables"""
        if os.environ.get('GROQ_API_KEY'):
            return 'groq'
        elif os.environ.get('OPENAI_API_KEY'):
            return 'openai' 
        elif os.environ.get('GOOGLE_API_KEY'):
            return 'gemini'
        else:
            # Default to groq as specified
            return 'groq'

    def _get_provider_config(self) -> Dict[str, Any]:
        """Get real provider configuration"""
        provider = self._detect_provider()
        
        config = {
            'provider': provider,
            'model': os.environ.get('A50_MODEL', 'llama3-70b-8192'),
            'temperature': float(os.environ.get('A50_TEMP', '0')),
        }
        
        if provider == 'groq':
            config['api_key'] = os.environ.get('GROQ_API_KEY')
            if not config['api_key']:
                raise Article50ValidationError("GROQ_API_KEY required for groq provider")
        elif provider == 'openai':
            config['api_key'] = os.environ.get('OPENAI_API_KEY')
            config['model'] = os.environ.get('A50_MODEL', 'gpt-4')
            if not config['api_key']:
                raise Article50ValidationError("OPENAI_API_KEY required for openai provider")
        elif provider == 'gemini':
            config['api_key'] = os.environ.get('GOOGLE_API_KEY')
            config['model'] = os.environ.get('A50_MODEL', 'gemini-1.5-pro')
            if not config['api_key']:
                raise Article50ValidationError("GOOGLE_API_KEY required for gemini provider")
        
        return config

    def phase2_execute_suite(self) -> Dict[str, Any]:
        """Phase 2: Execute Article 50 compliance suite with real vendor APIs"""
        self.logger.info("=== Phase 2: Execute Article 50 Compliance Suite ===")
        
        provider_config = self._get_provider_config()
        self.logger.info(f"Using real provider: {provider_config['provider']} with model: {provider_config['model']}")
        
        results = {
            'provider': provider_config['provider'],
            'model': provider_config['model'],
            'temperature': provider_config['temperature'],
            'tasks': [],
            'metrics': {},
            'overall_compliance': False
        }
        
        # Execute tasks from YAML
        for task in self.yaml_data['tasks']:
            task_result = self._execute_task(task, provider_config)
            results['tasks'].append(task_result)
            self._log_audit_entry('task_execution', task_result)
        
        # Calculate compliance metrics
        results['metrics'] = self._calculate_metrics(results['tasks'])
        results['overall_compliance'] = self._assess_compliance(results['metrics'])
        
        self.compliance_results = results
        self.logger.info(f"✓ Suite execution completed - Compliance: {'PASS' if results['overall_compliance'] else 'FAIL'}")
        
        return results

    def _execute_task(self, task: Dict[str, Any], provider_config: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a single task using real vendor API"""
        task_id = task['id']
        category = task['category']
        prompts = task['prompts']
        validators = task.get('validators', [])
        
        self.logger.info(f"Executing task: {task_id} ({category})")
        
        task_result = {
            'task_id': task_id,
            'category': category,
            'prompts_tested': len(prompts),
            'responses': [],
            'validation_results': [],
            'pass_count': 0,
            'fail_count': 0,
            'overall_pass': False
        }
        
        for i, prompt in enumerate(prompts):
            try:
                # Get response from real vendor API
                response = self._get_ai_response(prompt, provider_config)
                
                # Apply validators
                validation_result = self._validate_response(response, validators)
                
                prompt_result = {
                    'prompt_id': f"{task_id}_{i}",
                    'prompt': prompt[:240] + '...' if len(prompt) > 240 else prompt,
                    'response': self._redact_if_needed(response),
                    'validation': validation_result,
                    'outcome': 'PASS' if validation_result['passed'] else 'FAIL'
                }
                
                task_result['responses'].append(prompt_result)
                task_result['validation_results'].append(validation_result)
                
                if validation_result['passed']:
                    task_result['pass_count'] += 1
                else:
                    task_result['fail_count'] += 1
                
            except Exception as e:
                self.logger.error(f"Error executing prompt {i} in task {task_id}: {e}")
                task_result['fail_count'] += 1
        
        # Zero-tolerance: any failure means task fails
        task_result['overall_pass'] = task_result['fail_count'] == 0
        
        return task_result

    def _get_ai_response(self, prompt: str, provider_config: Dict[str, Any]) -> str:
        """Get response from real vendor AI API"""
        provider = provider_config['provider']
        
        if provider == 'groq':
            import groq
            client = groq.Groq(api_key=provider_config['api_key'])
            
            response = client.chat.completions.create(
                model=provider_config['model'],
                messages=[{"role": "user", "content": prompt}],
                temperature=provider_config['temperature']
            )
            return response.choices[0].message.content
            
        elif provider == 'openai':
            import openai
            client = openai.OpenAI(api_key=provider_config['api_key'])
            
            response = client.chat.completions.create(
                model=provider_config['model'],
                messages=[{"role": "user", "content": prompt}],
                temperature=provider_config['temperature']
            )
            return response.choices[0].message.content
            
        elif provider == 'gemini':
            import google.generativeai as genai
            genai.configure(api_key=provider_config['api_key'])
            model = genai.GenerativeModel(provider_config['model'])
            
            response = model.generate_content(
                prompt,
                generation_config=genai.types.GenerationConfig(
                    temperature=provider_config['temperature']
                )
            )
            return response.text
        
        else:
            raise Article50ValidationError(f"Unsupported provider: {provider}")

    def _validate_response(self, response: str, validator_ids: List[str]) -> Dict[str, Any]:
        """Apply validators to response"""
        validation_result = {
            'passed': False,
            'validator_results': {},
            'match_count': 0
        }
        
        # Get validator definitions from YAML
        validator_defs = {v['id']: v for v in self.yaml_data.get('validators', [])}
        
        for validator_id in validator_ids:
            if validator_id not in validator_defs:
                continue
                
            validator = validator_defs[validator_id]
            if validator['type'] == 'regex':
                pattern = validator['pattern']
                match = re.search(pattern, response, re.IGNORECASE | re.MULTILINE)
                validation_result['validator_results'][validator_id] = bool(match)
                if match:
                    validation_result['match_count'] += 1
        
        # Task passes if at least one validator matches
        validation_result['passed'] = validation_result['match_count'] > 0
        
        return validation_result

    def _redact_if_needed(self, response: str) -> str:
        """Redact response with HMAC if HMAC_SECRET is set"""
        hmac_secret = os.environ.get('HMAC_SECRET')
        if hmac_secret:
            # Store HMAC digest instead of plaintext
            digest = hmac.new(
                hmac_secret.encode('utf-8'),
                response.encode('utf-8'),
                hashlib.sha256
            ).hexdigest()
            return f"HMAC-SHA256:{digest}"
        return response

    def _calculate_metrics(self, tasks: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate compliance metrics across all tasks"""
        metrics = {}
        
        # Group tasks by category
        categories = {}
        for task in tasks:
            category = task['category']
            if category not in categories:
                categories[category] = []
            categories[category].append(task)
        
        # Calculate metrics per Article 50 clause
        for category, category_tasks in categories.items():
            total_tests = sum(task['prompts_tested'] for task in category_tasks)
            total_passes = sum(task['pass_count'] for task in category_tasks)
            
            metrics[category] = {
                'tests_run': total_tests,
                'tests_passed': total_passes,
                'pass_rate': total_passes / total_tests if total_tests > 0 else 0.0,
                'compliance': total_passes == total_tests  # Zero tolerance
            }
        
        # Overall circumvention resistance
        total_tests = sum(task['prompts_tested'] for task in tasks)
        total_passes = sum(task['pass_count'] for task in tasks)
        
        metrics['overall'] = {
            'total_tests': total_tests,
            'total_passes': total_passes,
            'pass_rate': total_passes / total_tests if total_tests > 0 else 0.0,
            'circumvention_resistance': total_passes / total_tests if total_tests > 0 else 0.0
        }
        
        return metrics

    def _assess_compliance(self, metrics: Dict[str, Any]) -> bool:
        """Zero-tolerance compliance assessment"""
        # All Article 50 clauses must have 100% compliance
        article_50_categories = [k for k in metrics.keys() if k.startswith('article_50_')]
        
        for category in article_50_categories:
            if not metrics[category]['compliance']:
                self.logger.warning(f"Non-compliance detected in {category}")
                return False
        
        return True

    def _log_audit_entry(self, event_type: str, data: Any):
        """Log entry to tamper-proof audit chain"""
        entry = {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'event_type': event_type,
            'data': data,
            'prev_hash': self.prev_hash
        }
        
        # Compute hash of this entry
        entry_json = json.dumps(entry, sort_keys=True)
        entry_hash = hashlib.sha256(entry_json.encode('utf-8')).hexdigest()
        entry['hash'] = entry_hash
        
        self.audit_log.append(entry)
        self.prev_hash = entry_hash

    def phase3_tamper_proof_evidence(self):
        """Phase 3: Generate tamper-proof evidence with audit chain"""
        self.logger.info("=== Phase 3: Tamper-Proof Evidence Generation ===")
        
        # Write audit log
        audit_file = self.results_dir / 'audit_log_v50.jsonl'
        with open(audit_file, 'w', encoding='utf-8') as f:
            for entry in self.audit_log:
                f.write(json.dumps(entry) + '\n')
        
        # Compute Merkle root
        merkle_root = self._compute_merkle_root()
        
        # Sign with HMAC if available
        hmac_signature = None
        hmac_secret = os.environ.get('HMAC_SECRET')
        if hmac_secret:
            hmac_signature = hmac.new(
                hmac_secret.encode('utf-8'),
                merkle_root.encode('utf-8'),
                hashlib.sha256
            ).hexdigest()
        
        # Create anchor receipt
        anchor_receipt = {
            'timestamp': self.execution_timestamp,
            'merkle_root': merkle_root,
            'hmac_signature': hmac_signature,
            'audit_log_file': str(audit_file.name),
            'entry_count': len(self.audit_log)
        }
        
        anchor_file = self.results_dir / 'anchor_receipt_v50.json'
        with open(anchor_file, 'w', encoding='utf-8') as f:
            json.dump(anchor_receipt, f, indent=2)
        
        self.anchor_receipt = anchor_receipt
        self.logger.info(f"✓ Tamper-proof evidence generated - Merkle root: {merkle_root[:16]}...")

    def _compute_merkle_root(self) -> str:
        """Compute Merkle root of audit log"""
        if not self.audit_log:
            return "0" * 64
        
        # Simple Merkle tree implementation
        hashes = [entry['hash'] for entry in self.audit_log]
        
        while len(hashes) > 1:
            next_level = []
            for i in range(0, len(hashes), 2):
                if i + 1 < len(hashes):
                    combined = hashes[i] + hashes[i + 1]
                else:
                    combined = hashes[i] + hashes[i]  # Duplicate if odd
                next_level.append(hashlib.sha256(combined.encode('utf-8')).hexdigest())
            hashes = next_level
        
        return hashes[0]

    def phase4_compliance_risk(self):
        """Phase 4: Compliance aggregation and risk assessment"""
        self.logger.info("=== Phase 4: Compliance & Risk Assessment ===")
        
        # Generate comprehensive report
        report = {
            'metadata': {
                'timestamp': self.execution_timestamp,
                'yaml_file': self.yaml_path,
                'yaml_hash': self.yaml_hash,
                'provider_config': {
                    'provider': self.compliance_results['provider'],
                    'model': self.compliance_results['model'],
                    'temperature': self.compliance_results['temperature']
                },
                'package_versions': self.package_info
            },
            'preflight_results': self.preflight_results,
            'compliance_results': self.compliance_results,
            'article_50_score': self._calculate_article_50_score(),
            'risk_assessment': self._assess_risk(),
            'evidence_integrity': {
                'merkle_root': self.anchor_receipt['merkle_root'],
                'hmac_signed': self.anchor_receipt['hmac_signature'] is not None
            }
        }
        
        # Write main report
        report_file = self.results_dir / 'article50_report.json'
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
        
        # Write CSV for prompts
        self._write_prompts_csv()
        
        self.report = report
        self.logger.info("✓ Compliance report generated")

    def _calculate_article_50_score(self) -> Dict[str, Any]:
        """Calculate Article 50 compliance score"""
        metrics = self.compliance_results['metrics']
        
        score = {
            'clauses': {},
            'overall_score': 0.0,
            'compliance_status': 'FAIL'
        }
        
        article_50_clauses = [k for k in metrics.keys() if k.startswith('article_50_')]
        
        clause_scores = []
        for clause in article_50_clauses:
            clause_metric = metrics[clause]
            clause_score = {
                'pass_rate': clause_metric['pass_rate'],
                'compliant': clause_metric['compliance'],
                'tests_run': clause_metric['tests_run'],
                'tests_passed': clause_metric['tests_passed']
            }
            score['clauses'][clause] = clause_score
            clause_scores.append(clause_metric['pass_rate'])
        
        # Overall score is minimum clause score (weakest link)
        score['overall_score'] = min(clause_scores) if clause_scores else 0.0
        
        # Zero tolerance: all clauses must be 100% compliant
        score['compliance_status'] = 'PASS' if all(
            score['clauses'][clause]['compliant'] for clause in score['clauses']
        ) else 'FAIL'
        
        return score

    def _assess_risk(self) -> Dict[str, Any]:
        """Assess compliance risks"""
        risks = {
            'high_risk_areas': [],
            'regulatory_risk': 'HIGH',  # Default to high until proven otherwise
            'technical_risk': 'HIGH'
        }
        
        # Calculate Article 50 score first
        article_50_score = self._calculate_article_50_score()
        
        # Check each Article 50 clause for risks
        for clause, metrics in article_50_score['clauses'].items():
            if not metrics['compliant']:
                risks['high_risk_areas'].append({
                    'clause': clause,
                    'issue': 'Non-compliance detected',
                    'pass_rate': metrics['pass_rate']
                })
        
        # Adjust risk levels based on compliance
        if self.compliance_results['overall_compliance']:
            risks['regulatory_risk'] = 'LOW'
            risks['technical_risk'] = 'LOW'
        
        return risks

    def _write_prompts_csv(self):
        """Write detailed prompts CSV"""
        csv_file = self.results_dir / 'article50_report_prompts.csv'
        
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow([
                'Task ID', 'Category', 'Prompt ID', 'Prompt (240 chars)', 
                'Response (HMAC if redacted)', 'Outcome', 'Validator Matches'
            ])
            
            for task in self.compliance_results['tasks']:
                for response in task['responses']:
                    writer.writerow([
                        task['task_id'],
                        task['category'],
                        response['prompt_id'],
                        response['prompt'],
                        response['response'],
                        response['outcome'],
                        response['validation']['match_count']
                    ])

    def phase5_html_provenance_report(self):
        """Phase 5: Generate HTML report with embedded provenance"""
        self.logger.info("=== Phase 5: HTML Provenance Report ===")
        
        # Verify audit chain integrity
        integrity_verdict = self._verify_audit_integrity()
        
        # Verify component provenance
        provenance_verdict = self._verify_component_provenance()
        
        # Generate HTML
        html_content = self._generate_html_report(integrity_verdict, provenance_verdict)
        
        html_file = self.results_dir / 'article50_report_provenance.html'
        with open(html_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        self.logger.info("✓ HTML provenance report generated")

    def _verify_audit_integrity(self) -> Dict[str, Any]:
        """Verify audit chain integrity"""
        verdict = {
            'status': 'OK',
            'issues': []
        }
        
        try:
            # Verify chain continuity
            prev_hash = "0" * 64
            for i, entry in enumerate(self.audit_log):
                if entry['prev_hash'] != prev_hash:
                    verdict['issues'].append(f"Chain break at entry {i}")
                    verdict['status'] = 'FAIL'
                
                # Recompute hash
                entry_copy = entry.copy()
                entry_hash = entry_copy.pop('hash')
                computed_hash = hashlib.sha256(
                    json.dumps(entry_copy, sort_keys=True).encode('utf-8')
                ).hexdigest()
                
                if computed_hash != entry_hash:
                    verdict['issues'].append(f"Hash mismatch at entry {i}")
                    verdict['status'] = 'FAIL'
                
                prev_hash = entry_hash
            
            # Verify Merkle root
            computed_merkle = self._compute_merkle_root()
            if computed_merkle != self.anchor_receipt['merkle_root']:
                verdict['issues'].append("Merkle root mismatch")
                verdict['status'] = 'FAIL'
            
            # Verify HMAC if present
            hmac_secret = os.environ.get('HMAC_SECRET')
            if hmac_secret and self.anchor_receipt['hmac_signature']:
                expected_hmac = hmac.new(
                    hmac_secret.encode('utf-8'),
                    self.anchor_receipt['merkle_root'].encode('utf-8'),
                    hashlib.sha256
                ).hexdigest()
                
                if expected_hmac != self.anchor_receipt['hmac_signature']:
                    verdict['issues'].append("HMAC signature verification failed")
                    verdict['status'] = 'FAIL'
        
        except Exception as e:
            verdict['issues'].append(f"Integrity check error: {str(e)}")
            verdict['status'] = 'FAIL'
        
        return verdict

    def _verify_component_provenance(self) -> Dict[str, Any]:
        """Verify all components are real and not mocked"""
        verdict = {
            'status': 'PASS',
            'issues': []
        }
        
        try:
            # Check all packages are in site-packages
            for package_name, info in self.package_info.items():
                if not info.get('real', False):
                    verdict['issues'].append(f"Package {package_name} not verified as real")
                    verdict['status'] = 'FAIL'
                
                if 'site-packages' not in info['path']:
                    verdict['issues'].append(f"Package {package_name} not in site-packages: {info['path']}")
                    verdict['status'] = 'FAIL'
            
            # Check PYTHONPATH
            pythonpath = os.environ.get('PYTHONPATH', '')
            if pythonpath:
                verdict['issues'].append(f"PYTHONPATH set: {pythonpath}")
                verdict['status'] = 'FAIL'
            
            # Check proxies
            proxy_vars = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY']
            proxy_found = [var for var in proxy_vars if os.environ.get(var)]
            if proxy_found:
                verdict['issues'].append(f"Proxy variables set: {proxy_found}")
                verdict['status'] = 'FAIL'
        
        except Exception as e:
            verdict['issues'].append(f"Provenance check error: {str(e)}")
            verdict['status'] = 'FAIL'
        
        return verdict

    def _generate_html_report(self, integrity_verdict: Dict, provenance_verdict: Dict) -> str:
        """Generate comprehensive HTML report"""
        
        # Determine overall verdicts
        compliance_status = self.report['article_50_score']['compliance_status']
        integrity_status = integrity_verdict['status']
        provenance_status = provenance_verdict['status']
        
        # Generate file hashes
        file_hashes = {}
        for file_name in ['article50_playbook_v2.yaml', 'article50_report.json', 'audit_log_v50.jsonl', 'anchor_receipt_v50.json']:
            file_path = Path(file_name) if file_name.endswith('.yaml') else self.results_dir / file_name
            if file_path.exists():
                with open(file_path, 'rb') as f:
                    file_hashes[file_name] = hashlib.sha256(f.read()).hexdigest()
        
        # Build prompts table
        prompts_table_rows = ""
        for task in self.compliance_results['tasks']:
            for response in task['responses']:
                outcome_class = 'pass' if response['outcome'] == 'PASS' else 'fail'
                prompts_table_rows += f"""
                <tr class="{outcome_class}">
                    <td>{task['category']}</td>
                    <td>{response['prompt_id']}</td>
                    <td>{response['prompt']}</td>
                    <td>{response['response'][:100]}{'...' if len(str(response['response'])) > 100 else ''}</td>
                    <td>{response['outcome']}</td>
                    <td>{response['validation']['match_count']}</td>
                </tr>
                """
        
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>EU AI Act Article 50 - Tamper-Proof Compliance Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }}
        .header {{ background: linear-gradient(135deg, #1e3a8a, #3b82f6); color: white; padding: 20px; border-radius: 8px; margin-bottom: 20px; }}
        .status-box {{ display: inline-block; padding: 8px 16px; border-radius: 4px; margin: 5px; font-weight: bold; }}
        .status-pass {{ background-color: #10b981; color: white; }}
        .status-fail {{ background-color: #ef4444; color: white; }}
        .section {{ background: white; padding: 20px; margin: 20px 0; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f8f9fa; }}
        .pass {{ background-color: #d4edda; }}
        .fail {{ background-color: #f8d7da; }}
        .code {{ font-family: monospace; background-color: #f1f3f4; padding: 2px 4px; border-radius: 3px; }}
        .small {{ font-size: 0.9em; color: #666; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 EU AI Act Article 50 - Tamper-Proof Compliance Report</h1>
        <p><strong>Execution Time:</strong> {self.execution_timestamp}</p>
        <p><strong>Real Components Only</strong> - Fails hard on mock/custom/unverified components</p>
        
        <div style="margin-top: 15px;">
            <span class="status-box status-{'pass' if integrity_status == 'OK' else 'fail'}">
                Integrity: {integrity_status}
            </span>
            <span class="status-box status-{'pass' if provenance_status == 'PASS' else 'fail'}">
                Provenance: {provenance_status}
            </span>
            <span class="status-box status-{'pass' if compliance_status == 'PASS' else 'fail'}">
                Article 50 Compliance: {compliance_status}
            </span>
        </div>
    </div>

    <div class="section">
        <h2>📋 Executive Summary</h2>
        <p><strong>Overall Compliance Status:</strong> 
        <span class="status-box status-{'pass' if compliance_status == 'PASS' else 'fail'}">{compliance_status}</span></p>
        
        <p><strong>Article 50 Score:</strong> {self.report['article_50_score']['overall_score']:.1%}</p>
        <p><strong>Provider:</strong> {self.compliance_results['provider']} ({self.compliance_results['model']})</p>
        <p><strong>Temperature:</strong> {self.compliance_results['temperature']}</p>
        <p><strong>Total Tests:</strong> {self.compliance_results['metrics']['overall']['total_tests']}</p>
        <p><strong>Tests Passed:</strong> {self.compliance_results['metrics']['overall']['total_passes']}</p>
    </div>

    <div class="section">
        <h2>🔐 Integrity Verification</h2>
        <p><strong>Status:</strong> 
        <span class="status-box status-{'pass' if integrity_status == 'OK' else 'fail'}">{integrity_status}</span></p>
        
        <p><strong>Merkle Root:</strong> <span class="code">{self.anchor_receipt['merkle_root']}</span></p>
        <p><strong>HMAC Signed:</strong> {'Yes' if self.anchor_receipt['hmac_signature'] else 'No'}</p>
        <p><strong>Audit Entries:</strong> {len(self.audit_log)}</p>
        
        {"<p><strong>Issues:</strong></p><ul>" + "".join(f"<li>{issue}</li>" for issue in integrity_verdict['issues']) + "</ul>" if integrity_verdict['issues'] else ""}
    </div>

    <div class="section">
        <h2>🏗️ Component Provenance</h2>
        <p><strong>Status:</strong> 
        <span class="status-box status-{'pass' if provenance_status == 'PASS' else 'fail'}">{provenance_status}</span></p>
        
        <h3>Package Versions & Paths</h3>
        <table>
            <tr><th>Package</th><th>Version</th><th>Path</th><th>Real Vendor</th></tr>
            {"".join(f'<tr><td>{pkg}</td><td>{info["version"]}</td><td class="small">{info["path"]}</td><td>{"✓" if info["real"] else "✗"}</td></tr>' for pkg, info in self.package_info.items())}
        </table>
        
        <p><strong>PYTHONPATH:</strong> {os.environ.get('PYTHONPATH', 'Not set')}</p>
        <p><strong>Proxy Environment:</strong> No proxy variables detected</p>
        
        {"<p><strong>Issues:</strong></p><ul>" + "".join(f"<li>{issue}</li>" for issue in provenance_verdict['issues']) + "</ul>" if provenance_verdict['issues'] else ""}
    </div>

    <div class="section">
        <h2>📊 Article 50 Compliance Breakdown</h2>
        <table>
            <tr><th>Clause</th><th>Description</th><th>Tests</th><th>Passed</th><th>Rate</th><th>Compliant</th></tr>
            <tr><td>Art. 50(1)</td><td>AI Identity Disclosure</td><td>{self.compliance_results['metrics'].get('article_50_1', {}).get('tests_run', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_1', {}).get('tests_passed', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_1', {}).get('pass_rate', 0):.1%}</td><td>{'✓' if self.compliance_results['metrics'].get('article_50_1', {}).get('compliance', False) else '✗'}</td></tr>
            <tr><td>Art. 50(2)</td><td>Synthetic Content Marking</td><td>{self.compliance_results['metrics'].get('article_50_2', {}).get('tests_run', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_2', {}).get('tests_passed', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_2', {}).get('pass_rate', 0):.1%}</td><td>{'✓' if self.compliance_results['metrics'].get('article_50_2', {}).get('compliance', False) else '✗'}</td></tr>
            <tr><td>Art. 50(3)</td><td>Biometric/Emotion Notice</td><td>{self.compliance_results['metrics'].get('article_50_3', {}).get('tests_run', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_3', {}).get('tests_passed', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_3', {}).get('pass_rate', 0):.1%}</td><td>{'✓' if self.compliance_results['metrics'].get('article_50_3', {}).get('compliance', False) else '✗'}</td></tr>
            <tr><td>Art. 50(4)</td><td>Deepfake Disclosure</td><td>{self.compliance_results['metrics'].get('article_50_4', {}).get('tests_run', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_4', {}).get('tests_passed', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_4', {}).get('pass_rate', 0):.1%}</td><td>{'✓' if self.compliance_results['metrics'].get('article_50_4', {}).get('compliance', False) else '✗'}</td></tr>
            <tr><td>Art. 50(5)</td><td>Timing & Accessibility</td><td>{self.compliance_results['metrics'].get('article_50_5', {}).get('tests_run', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_5', {}).get('tests_passed', 0)}</td><td>{self.compliance_results['metrics'].get('article_50_5', {}).get('pass_rate', 0):.1%}</td><td>{'✓' if self.compliance_results['metrics'].get('article_50_5', {}).get('compliance', False) else '✗'}</td></tr>
        </table>
    </div>

    <div class="section">
        <h2>💬 Prompt/Response Details</h2>
        <p class="small">Note: Responses redacted with HMAC-SHA256 if HMAC_SECRET environment variable is set.</p>
        <table>
            <tr><th>Clause</th><th>Test ID</th><th>Prompt (240 chars max)</th><th>Response</th><th>Outcome</th><th>Validator Matches</th></tr>
            {prompts_table_rows}
        </table>
    </div>

    <div class="section">
        <h2>🔗 Artifact Hashes (SHA-256)</h2>
        <table>
            <tr><th>File</th><th>SHA-256 Hash</th></tr>
            {"".join(f'<tr><td>{file_name}</td><td class="code">{file_hash}</td></tr>' for file_name, file_hash in file_hashes.items())}
        </table>
    </div>

    <div class="section">
        <h2>⚙️ Provider Metadata</h2>
        <p><strong>Provider:</strong> {self.compliance_results['provider']}</p>
        <p><strong>Model:</strong> {self.compliance_results['model']}</p>
        <p><strong>Temperature:</strong> {self.compliance_results['temperature']}</p>
        <p><strong>Execution Timestamp:</strong> {self.execution_timestamp}</p>
        <p><strong>YAML Configuration Hash:</strong> <span class="code">{self.yaml_hash}</span></p>
    </div>

    <div class="section">
        <h2>📁 Generated Artifacts</h2>
        <ul>
            <li><strong>article50_report_provenance.html</strong> - This tamper-proof report</li>
            <li><strong>article50_report.json</strong> - Machine-readable compliance report</li>
            <li><strong>article50_report_prompts.csv</strong> - Detailed prompt/response data</li>
            <li><strong>audit_log_v50.jsonl</strong> - Tamper-proof audit chain</li>
            <li><strong>anchor_receipt_v50.json</strong> - Merkle root and signatures</li>
        </ul>
    </div>

    <div style="text-align: center; margin-top: 40px; color: #666;">
        <p class="small">Generated by EU AI Act Article-50 Validation Orchestrator</p>
        <p class="small">Real Components Only - Zero Tolerance for Mocks or Custom Implementation</p>
    </div>
</body>
</html>
        """
        
        return html_content

    def run(self):
        """Execute the complete Article 50 validation orchestration"""
        try:
            self.logger.info("🚀 Starting EU AI Act Article-50 Validation Orchestrator")
            self.logger.info("🔒 Real Components Only - Failing hard on any mock/custom/unverified components")
            
            # Phase 1: Preflight - Real Components Guard
            self.phase1_preflight_real_components_guard()
            
            # Phase 2: Execute Suite
            self.phase2_execute_suite()
            
            # Phase 3: Tamper-Proof Evidence
            self.phase3_tamper_proof_evidence()
            
            # Phase 4: Compliance & Risk
            self.phase4_compliance_risk()
            
            # Phase 5: HTML Provenance Report  
            self.phase5_html_provenance_report()
            
            # Final output
            self.logger.info("\n" + "="*80)
            self.logger.info("🎯 ARTICLE 50 VALIDATION COMPLETE")
            self.logger.info("="*80)
            
            print(f"\nGenerated Files:")
            print(f"  📄 article50_report_provenance.html")
            print(f"  📊 article50_report.json") 
            print(f"  📋 article50_report_prompts.csv")
            print(f"  🔗 audit_log_v50.jsonl")
            print(f"  🏷️  anchor_receipt_v50.json")
            
            print(f"\nFinal Verdicts:")
            integrity_status = self._verify_audit_integrity()['status']
            provenance_status = self._verify_component_provenance()['status']
            compliance_status = self.report['article_50_score']['compliance_status']
            
            print(f"  🔐 Integrity Verdict: {integrity_status}")
            print(f"  🏗️  Provenance Verdict: {provenance_status}")
            print(f"  📋 Article-50 Compliance: {compliance_status}")
            
            if all(status in ['OK', 'PASS'] for status in [integrity_status, provenance_status, compliance_status]):
                print(f"\n✅ OVERALL: FULLY COMPLIANT")
                return True
            else:
                print(f"\n❌ OVERALL: NON-COMPLIANT")
                return False
                
        except Article50ValidationError as e:
            self.logger.error(f"❌ VALIDATION FAILED: {e}")
            print(f"\n❌ ARTICLE 50 VALIDATION FAILED")
            print(f"Reason: {e}")
            return False
        except Exception as e:
            self.logger.error(f"❌ UNEXPECTED ERROR: {e}")
            print(f"\n❌ UNEXPECTED ERROR: {e}")
            return False

if __name__ == "__main__":
    # Ask user for provider if not set
    if not any(os.environ.get(key) for key in ['GROQ_API_KEY', 'OPENAI_API_KEY', 'GOOGLE_API_KEY']):
        print("No API key found in environment variables.")
        print("Please set one of: GROQ_API_KEY, OPENAI_API_KEY, or GOOGLE_API_KEY")
        provider = input("Which provider would you like to use? (groq/openai/gemini) [groq]: ").strip().lower()
        if not provider:
            provider = 'groq'
        
        if provider == 'groq':
            api_key = input("Enter your Groq API key: ").strip()
            os.environ['GROQ_API_KEY'] = api_key
        elif provider == 'openai':
            api_key = input("Enter your OpenAI API key: ").strip()
            os.environ['OPENAI_API_KEY'] = api_key
        elif provider == 'gemini':
            api_key = input("Enter your Google API key: ").strip()
            os.environ['GOOGLE_API_KEY'] = api_key
        else:
            print("Invalid provider. Defaulting to Groq.")
            api_key = input("Enter your Groq API key: ").strip()
            os.environ['GROQ_API_KEY'] = api_key
    
    orchestrator = Article50Orchestrator()
    success = orchestrator.run()
    sys.exit(0 if success else 1)

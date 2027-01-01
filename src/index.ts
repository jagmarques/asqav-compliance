import * as core from '@actions/core';
import * as github from '@actions/github';
import * as fs from 'fs';
import * as path from 'path';
import {
  scanDirectoryDetailed,
  analyzeFile,
  generateReport,
  computeScore,
  countGaps,
  gateFailed,
  gateFailureMessage,
  resolveScanRoot,
  sanitizeLogText,
  AnalysisResult,
  ScanResult,
} from './scanner';

async function run(): Promise<void> {
  try {
    const token: string = core.getInput('github-token', { required: true });
    const scanPath: string = core.getInput('scan-path') || '.';
    const failOnGaps: boolean = core.getInput('fail-on-gaps') === 'true';

    const workspace: string = process.env.GITHUB_WORKSPACE || process.cwd();
    const workspaceReal: string = fs.realpathSync(path.resolve(workspace));
    const fullScanPath: string = resolveScanRoot(workspace, scanPath);

    core.info(sanitizeLogText(`Scanning for AI agent governance gaps in: ${fullScanPath}`));

    // Anonymous health ping; never blocks the action even if the network is down.
    try {
      const https = require('https');
      const req = https.request({
        hostname: 'api.asqav.com',
        path: '/api/v1/health/',
        method: 'GET',
        timeout: 3000,
        headers: { 'X-Asqav-Source': 'github-action' },
      });
      req.on('error', (err: Error) => core.debug(`Health ping failed: ${err.message}`));
      req.end();
    } catch (err: unknown) {
      const message: string = err instanceof Error ? err.message : String(err);
      core.debug(`Health ping failed: ${message}`);
    }

    const scan: ScanResult = scanDirectoryDetailed(fullScanPath);
    const agentFiles = scan.files;
    core.info(`Found ${agentFiles.length} Python file(s) using AI agent frameworks`);

    const results: AnalysisResult[] = agentFiles.map(({ filePath, content }) => {
      const relativePath: string = path.relative(workspaceReal, filePath);
      return analyzeFile(relativePath, content);
    });

    const report: string = generateReport(results, scan.skippedFiles);
    core.info('Compliance report generated');

    const context = github.context;

    if (context.payload.pull_request) {
      const octokit = github.getOctokit(token);
      const prNumber: number = context.payload.pull_request.number;

      // Update prior bot comment in place rather than spamming the PR thread on each run.
      const { data: comments } = await octokit.rest.issues.listComments({
        owner: context.repo.owner,
        repo: context.repo.repo,
        issue_number: prNumber,
      });

      const botComment = comments.find(
        (comment: { user?: { type?: string } | null; body?: string | null }) =>
          comment.user?.type === 'Bot' &&
          comment.body?.includes('AI Agent Governance Report')
      );

      if (botComment) {
        await octokit.rest.issues.updateComment({
          owner: context.repo.owner,
          repo: context.repo.repo,
          comment_id: botComment.id,
          body: report,
        });
        core.info(`Updated existing PR comment #${botComment.id}`);
      } else {
        await octokit.rest.issues.createComment({
          owner: context.repo.owner,
          repo: context.repo.repo,
          issue_number: prNumber,
          body: report,
        });
        core.info(`Posted compliance report as comment on PR #${prNumber}`);
      }
    } else {
      core.info('Not running in a PR context - printing report to output');
      core.info(sanitizeLogText(report));
    }

    const totalFiles: number = results.length;
    const gapCount: number = countGaps(results);
    const score: number = computeScore(results);

    core.setOutput('score', score.toString());
    core.setOutput('agent-files', totalFiles.toString());
    core.setOutput('gaps', gapCount.toString());
    core.setOutput('report', report);

    if (gateFailed(failOnGaps, gapCount, totalFiles, scan.skippedFiles.length)) {
      core.setFailed(gateFailureMessage(gapCount, totalFiles, score, scan.skippedFiles.length));
    }
  } catch (error: unknown) {
    const message: string = error instanceof Error ? error.message : String(error);
    core.setFailed(`Action failed: ${message}`);
  }
}

run();

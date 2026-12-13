import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Box, Stack, Inline, Text, Heading, Lozenge, Button, SectionMessage, Spinner, ProgressBar, Strong, Code,
} from '@forge/react';
import { invoke } from '@forge/bridge';

const VERDICT = {
  Safe: { appearance: 'success', title: 'Safe for agents', msg: 'success' },
  Caution: { appearance: 'moved', title: 'Caution — untrusted instructions', msg: 'warning' },
  Block: { appearance: 'removed', title: 'Block — do not let agents act', msg: 'error' },
};
const SEV = { critical: 'removed', high: 'removed', medium: 'moved', low: 'default' };

const App = () => {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState('');
  const [done, setDone] = useState('');

  const scan = () => invoke('scan').then(setData).catch((e) => setError(String(e.message || e)));
  useEffect(() => { scan(); }, []);

  if (error) return <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage>;
  if (!data) return <Inline space="space.100" alignBlock="center"><Spinner /><Text>Scanning issue…</Text></Inline>;

  const v = VERDICT[data.verdict];
  const quarantined = (data.labels || []).includes('agentguard-quarantine');
  const cleared = (data.labels || []).includes('agentguard-cleared');

  const act = async (name) => {
    setBusy(name);
    try {
      await invoke(name, { issueKey: data.issueKey, score: data.score, verdict: data.verdict });
      setDone(name === 'quarantine' ? 'Quarantined. Agents are warned off this issue.' : 'Marked safe for agents.');
      await scan();
    } catch (e) { setError(String(e.message || e)); }
    setBusy('');
  };

  return (
    <Stack space="space.200">
      <Inline space="space.150" alignBlock="center">
        <Heading size="medium">🛡️ AgentGuard</Heading>
        <Lozenge appearance={v.appearance}>{data.verdict.toUpperCase()}</Lozenge>
        {quarantined && <Lozenge appearance="removed">QUARANTINED</Lozenge>}
        {cleared && !quarantined && <Lozenge appearance="success">CLEARED</Lozenge>}
      </Inline>

      <SectionMessage appearance={v.msg} title={v.title}>
        <Text>Risk score <Strong>{data.score}/100</Strong> · {data.findings.length} finding{data.findings.length === 1 ? '' : 's'} in summary, description and comments.</Text>
      </SectionMessage>

      <ProgressBar value={data.score / 100} ariaLabel="Risk score" />

      {data.findings.length > 0 && (
        <Stack space="space.100">
          {data.findings.map((f, i) => (
            <Box key={i} padding="space.100" backgroundColor="color.background.neutral">
              <Stack space="space.050">
                <Inline space="space.100" alignBlock="center">
                  <Lozenge appearance={SEV[f.severity]}>{f.severity.toUpperCase()}</Lozenge>
                  <Strong>{f.label}</Strong>
                  <Text>{f.category} · {f.source}</Text>
                </Inline>
                <Code>{f.snippet}</Code>
              </Stack>
            </Box>
          ))}
        </Stack>
      )}

      {done && <SectionMessage appearance="success"><Text>{done}</Text></SectionMessage>}

      <Inline space="space.100">
        <Button appearance="danger" isDisabled={busy !== '' || quarantined} onClick={() => act('quarantine')}>
          {busy === 'quarantine' ? 'Quarantining…' : 'Quarantine'}
        </Button>
        <Button appearance="primary" isDisabled={busy !== ''} onClick={() => act('markSafe')}>
          {busy === 'markSafe' ? 'Marking…' : 'Mark safe'}
        </Button>
        <Button appearance="subtle" isDisabled={busy !== ''} onClick={scan}>Rescan</Button>
      </Inline>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

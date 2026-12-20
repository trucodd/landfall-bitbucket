import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  CodeBlock,
  Heading,
  Inline,
  Lozenge,
  SectionMessage,
  Spinner,
  Stack,
  Strong,
  Text,
  Textfield
} from '@forge/react';
import { invoke } from '@forge/bridge';

// Human-readable label for where the currently effective secret comes from.
const describeSecretSource = (source) => {
  if (source === 'kvs') return 'Managed here in Forge storage.';
  if (source === 'env') return 'Configured through the app environment variable.';
  return 'No shared secret is configured yet.';
};

const SettingsPage = () => {
  // Setup status returned by get-bridge-setup. It never contains the secret.
  const [setup, setSetup] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isBusy, setIsBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState(null);
  // The newly generated secret lives only in this component's memory. It is
  // intentionally never re-fetched, so refreshing the page clears it.
  const [newSecret, setNewSecret] = useState(null);

  // Loads the webtrigger URL and secret status. The secret value is never part
  // of this response; only whether one exists and where it comes from.
  const loadSetup = async () => {
    setIsLoading(true);
    setErrorMessage(null);
    try {
      const result = await invoke('get-bridge-setup');
      setSetup(result);
    } catch (error) {
      setErrorMessage(error?.message || 'Could not load the bridge settings.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadSetup();
  }, []);

  // Generates a fresh secret, stores it in Forge storage, and shows it once.
  const rotateSecret = async () => {
    setIsBusy(true);
    setErrorMessage(null);
    try {
      const result = await invoke('rotate-bridge-secret');
      setNewSecret(result.secret);
      setSetup((current) => ({
        ...(current || {}),
        hasSecret: true,
        secretSource: 'kvs'
      }));
    } catch (error) {
      setErrorMessage(error?.message || 'Could not generate a new secret.');
    } finally {
      setIsBusy(false);
    }
  };

  // Removes the stored secret so the workspace can disconnect cleanly.
  const clearSecret = async () => {
    setIsBusy(true);
    setErrorMessage(null);
    try {
      const result = await invoke('clear-bridge-secret');
      // Drop the one-time secret from memory as well.
      setNewSecret(null);
      setSetup((current) => ({
        ...(current || {}),
        hasSecret: result.hasSecret,
        secretSource: result.secretSource
      }));
    } catch (error) {
      setErrorMessage(error?.message || 'Could not disconnect the bridge.');
    } finally {
      setIsBusy(false);
    }
  };

  if (isLoading) {
    return (
      <Box padding="space.300">
        <Spinner size="large" />
      </Box>
    );
  }

  const isReady = Boolean(setup?.hasSecret);

  return (
    <Box padding="space.300">
      <Stack space="space.300">
        <Inline space="space.100" alignBlock="center">
          <Heading size="medium">Landfall Bridge</Heading>
          <Lozenge appearance={isReady ? 'success' : 'removed'}>
            {isReady ? 'Ready' : 'Needs secret'}
          </Lozenge>
        </Inline>

        <Text>
          Connect this Bitbucket workspace to Landfall in Jira. Share the web trigger URL and
          shared secret with your Jira admin, then paste them into the Landfall Settings page.
        </Text>

        {errorMessage && (
          <SectionMessage appearance="error" title="Something went wrong">
            <Text>{errorMessage}</Text>
          </SectionMessage>
        )}

        <Stack space="space.100">
          <Text>
            <Strong>Web Trigger URL</Strong>
          </Text>
          <Textfield value={setup?.webTriggerUrl || ''} isReadOnly isMonospaced />
          <Text>
            Paste this URL into <Strong>Jira Settings → Apps → Landfall Settings</Strong>.
          </Text>
        </Stack>

        <Stack space="space.100">
          <Text>
            <Strong>Shared secret</Strong>
          </Text>
          <Text>{describeSecretSource(setup?.secretSource)}</Text>

          {newSecret && (
            <SectionMessage appearance="warning" title="Copy this secret now">
              <Stack space="space.100">
                <Text>
                  This is the only time the new secret will be shown. Copy it into the Landfall
                  Settings page in Jira now; it cannot be retrieved again after you refresh or
                  leave this page.
                </Text>
                <CodeBlock text={newSecret} language="text" shouldWrapLongLines />
                <Button appearance="subtle" onClick={() => setNewSecret(null)}>
                  I have copied it
                </Button>
              </Stack>
            </SectionMessage>
          )}

          <Inline space="space.100">
            <Button appearance="primary" onClick={rotateSecret} isDisabled={isBusy}>
              {isReady ? 'Rotate secret' : 'Generate secret'}
            </Button>
            <Button appearance="subtle" onClick={clearSecret} isDisabled={isBusy || !isReady}>
              Disconnect
            </Button>
          </Inline>
        </Stack>
      </Stack>
    </Box>
  );
};

ForgeReconciler.render(<SettingsPage />);

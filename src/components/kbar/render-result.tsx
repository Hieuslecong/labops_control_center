import * as React from 'react';
import { KBarResults, useMatches, type ActionId, type ActionImpl } from 'kbar';
import ResultItem from './result-item';

function renderKBarRow({
  item,
  active,
  rootActionId
}: {
  item: string | ActionImpl;
  active: boolean;
  rootActionId: ActionId | null | undefined;
}) {
  if (typeof item === 'string') {
    return (
      <div className='text-muted-foreground px-4 pt-3 pb-1 text-xs font-medium tracking-wider uppercase'>
        {item}
      </div>
    );
  }
  return <ResultItem action={item} active={active} currentRootActionId={rootActionId ?? ''} />;
}

export default function RenderResults() {
  const { results, rootActionId } = useMatches();

  const handleRender = React.useCallback(
    ({ item, active }: { item: string | ActionImpl; active: boolean }) =>
      renderKBarRow({ item, active, rootActionId }),
    [rootActionId]
  );

  if (!results.length) {
    return (
      <div className='text-muted-foreground flex h-full items-center justify-center px-4 text-center text-sm'>
        No results found.
      </div>
    );
  }

  return <KBarResults items={results} onRender={handleRender} />;
}

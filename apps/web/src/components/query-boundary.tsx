import type { ReactNode } from "react";
import { EmptyState } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Loading } from "@/layout/app-shell";

/**
 * Shared query-error placeholder: fixed copy plus a Retry button that
 * refetches the failed query.
 */
export function QueryRetryEmptyState({
  icon,
  onRetry,
  title,
}: {
  icon: ReactNode;
  onRetry: () => void;
  title: string;
}) {
  return (
    <EmptyState
      icon={icon}
      title={title}
      description="Check your connection or permissions and try again."
      action={
        <Button variant="outline" size="sm" onClick={onRetry}>
          Retry
        </Button>
      }
    />
  );
}

/** Loading / error-retry / content switch for a read query. */
export function QueryBoundary({
  query,
  icon,
  title,
  children,
}: {
  query: { isLoading: boolean; isError: boolean; refetch: () => unknown };
  icon: ReactNode;
  title: string;
  children: ReactNode;
}) {
  if (query.isLoading) return <Loading />;
  if (query.isError) {
    return <QueryRetryEmptyState icon={icon} onRetry={() => query.refetch()} title={title} />;
  }
  return <>{children}</>;
}

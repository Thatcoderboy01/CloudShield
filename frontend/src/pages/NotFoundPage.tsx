import { Link } from "react-router-dom";
import { EmptyState, PageHeader } from "../components/ui/Primitives";

export default function NotFoundPage() {
  return (
    <>
      <PageHeader title="Page not found" description="This console has six pages. None of them matches this address." />
      <EmptyState title="Nothing here"><Link to="/" className="text-blue-300 hover:underline">Go to the Command Center</Link></EmptyState>
    </>
  );
}

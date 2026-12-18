import type { PluginClientContext } from "@getpaseo/plugin/client";
import { SidebarRow } from "@getpaseo/plugin/client/ui";
import { InboxScreen } from "./client/inbox-screen";

// One central sidebar entry hosting two views (Action default, read-only Fleet). Zero dashboard controls in Phase 1a.
export default function contribute(client: PluginClientContext) {
  const offScreen = client.addScreen({ id: "inbox", title: "Questions", Component: InboxScreen });
  const offSidebar = client.addSidebarHeaderItem({
    id: "inbox",
    title: "Questions",
    Component: ({ openScreen }) => <SidebarRow icon="ListChecks" label="Questions" onPress={() => openScreen({ screenId: "inbox" })} />,
  });
  return () => {
    offScreen();
    offSidebar();
  };
}

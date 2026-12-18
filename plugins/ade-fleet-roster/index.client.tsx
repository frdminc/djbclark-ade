import type { PluginClientContext, PluginSidebarItemProps } from "@getpaseo/plugin/client";
import { SidebarRow } from "@getpaseo/plugin/client/ui";
import { FleetScreen } from "./client/FleetScreen";

const SCREEN_ID = "fleet";

function FleetSidebarItem({ currentScreen, openScreen }: PluginSidebarItemProps) {
  return (
    <SidebarRow
      icon="List"
      label="Fleet"
      active={currentScreen?.screenId === SCREEN_ID}
      onPress={() => openScreen({ screenId: SCREEN_ID })}
    />
  );
}

/** Read-only fleet roster: one sidebar view, one screen, no controls, no server half. */
export default function contribute(client: PluginClientContext) {
  const removeScreen = client.addScreen({ id: SCREEN_ID, title: "Fleet", Component: FleetScreen });
  const removeItem = client.addSidebarHeaderItem({ id: SCREEN_ID, title: "Fleet", Component: FleetSidebarItem });
  return () => {
    removeItem();
    removeScreen();
  };
}

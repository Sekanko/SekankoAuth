package sekankodev.pl.sekankoauth.discord.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.servlet.FlashMap;
import org.springframework.web.servlet.support.SessionFlashMapManager;

/**
 * Result of linking Discord, shown on /account as the same flash attributes the account page uses for its own
 * actions. The handlers run in the security filter chain, outside Spring MVC, so the flash map is saved directly.
 */
final class DiscordLinkFlash {
    static final String ACCOUNT_URL = "/account";

    private static final SessionFlashMapManager FLASH_MAP_MANAGER = new SessionFlashMapManager();

    private DiscordLinkFlash() {
    }

    static void save(HttpServletRequest request, HttpServletResponse response, String messageKey, boolean success) {
        FlashMap flashMap = new FlashMap();
        flashMap.put("accountMessage", messageKey);
        flashMap.put("accountSuccess", success);
        flashMap.setTargetRequestPath(request.getContextPath() + ACCOUNT_URL);
        FLASH_MAP_MANAGER.saveOutputFlashMap(flashMap, request, response);
    }
}

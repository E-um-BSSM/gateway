package eum.gateway.handler;

public record BsmUserSyncRequest(
        String bsmId,
        String email,
        String username
) {
}

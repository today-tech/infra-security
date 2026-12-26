/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.oauth2.server.authorization.settings;

import java.io.Serial;
import java.time.Duration;
import java.util.Map;

import infra.util.Assert;
import infra.security.oauth2.core.oidc.OidcIdToken;
import infra.security.oauth2.jose.jws.SignatureAlgorithm;

/**
 * A facility for token configuration settings.
 *
 * @author Joe Grandja
 * @see AbstractSettings
 * @see ConfigurationSettingNames.Token
 */
public final class TokenSettings extends AbstractSettings {

  @Serial
  private static final long serialVersionUID = -2551292126445781141L;

  private TokenSettings(Map<String, Object> settings) {
    super(settings);
  }

  /**
   * Returns the time-to-live for an authorization code. The default is 5 minutes.
   *
   * @return the time-to-live for an authorization code
   */
  public Duration getAuthorizationCodeTimeToLive() {
    Duration authorizationCodeTimeToLive = getSetting(
            ConfigurationSettingNames.Token.AUTHORIZATION_CODE_TIME_TO_LIVE);
    Assert.notNull(authorizationCodeTimeToLive, "authorizationCodeTimeToLive is required");
    return authorizationCodeTimeToLive;
  }

  /**
   * Returns the time-to-live for an access token. The default is 5 minutes.
   *
   * @return the time-to-live for an access token
   */
  public Duration getAccessTokenTimeToLive() {
    Duration accessTokenTimeToLive = getSetting(ConfigurationSettingNames.Token.ACCESS_TOKEN_TIME_TO_LIVE);
    Assert.notNull(accessTokenTimeToLive, "accessTokenTimeToLive is required");
    return accessTokenTimeToLive;
  }

  /**
   * Returns the token format for an access token. The default is
   * {@link OAuth2TokenFormat#SELF_CONTAINED}.
   *
   * @return the token format for an access token
   */
  public OAuth2TokenFormat getAccessTokenFormat() {
    OAuth2TokenFormat accessTokenFormat = getSetting(ConfigurationSettingNames.Token.ACCESS_TOKEN_FORMAT);
    Assert.notNull(accessTokenFormat, "accessTokenFormat is required");
    return accessTokenFormat;
  }

  /**
   * Returns the time-to-live for a device code. The default is 5 minutes.
   *
   * @return the time-to-live for a device code
   */
  public Duration getDeviceCodeTimeToLive() {
    Duration deviceCodeTimeToLive = getSetting(ConfigurationSettingNames.Token.DEVICE_CODE_TIME_TO_LIVE);
    Assert.notNull(deviceCodeTimeToLive, "deviceCodeTimeToLive is required");
    return deviceCodeTimeToLive;
  }

  /**
   * Returns {@code true} if refresh tokens are reused when returning the access token
   * response, or {@code false} if a new refresh token is issued. The default is
   * {@code true}.
   *
   * @return {@code true} if refresh tokens are reused when returning the access token
   * response, {@code false} otherwise
   */
  public boolean isReuseRefreshTokens() {
    return Boolean.TRUE.equals(getSetting(ConfigurationSettingNames.Token.REUSE_REFRESH_TOKENS));
  }

  /**
   * Returns the time-to-live for a refresh token. The default is 60 minutes.
   *
   * @return the time-to-live for a refresh token
   */
  public Duration getRefreshTokenTimeToLive() {
    Duration refreshTokenTimeToLive = getSetting(ConfigurationSettingNames.Token.REFRESH_TOKEN_TIME_TO_LIVE);
    Assert.notNull(refreshTokenTimeToLive, "refreshTokenTimeToLive is required");
    return refreshTokenTimeToLive;
  }

  /**
   * Returns the {@link SignatureAlgorithm JWS} algorithm for signing the
   * {@link OidcIdToken ID Token}. The default is {@link SignatureAlgorithm#RS256
   * RS256}.
   *
   * @return the {@link SignatureAlgorithm JWS} algorithm for signing the
   * {@link OidcIdToken ID Token}
   */
  public SignatureAlgorithm getIdTokenSignatureAlgorithm() {
    SignatureAlgorithm idTokenSignatureAlgorithm = getSetting(
            ConfigurationSettingNames.Token.ID_TOKEN_SIGNATURE_ALGORITHM);
    Assert.notNull(idTokenSignatureAlgorithm, "idTokenSignatureAlgorithm is required");
    return idTokenSignatureAlgorithm;
  }

  /**
   * Returns {@code true} if access tokens must be bound to the client
   * {@code X509Certificate} received during client authentication when using the
   * {@code tls_client_auth} or {@code self_signed_tls_client_auth} method. The default
   * is {@code false}.
   *
   * @return {@code true} if access tokens must be bound to the client
   * {@code X509Certificate}, {@code false} otherwise
   */
  public boolean isX509CertificateBoundAccessTokens() {
    return Boolean.TRUE.equals(getSetting(ConfigurationSettingNames.Token.X509_CERTIFICATE_BOUND_ACCESS_TOKENS));
  }

  /**
   * Constructs a new {@link Builder} with the default settings.
   *
   * @return the {@link Builder}
   */
  public static Builder builder() {
    return new Builder().authorizationCodeTimeToLive(Duration.ofMinutes(5))
            .accessTokenTimeToLive(Duration.ofMinutes(5))
            .accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)
            .deviceCodeTimeToLive(Duration.ofMinutes(5))
            .reuseRefreshTokens(true)
            .refreshTokenTimeToLive(Duration.ofMinutes(60))
            .idTokenSignatureAlgorithm(SignatureAlgorithm.RS256)
            .x509CertificateBoundAccessTokens(false);
  }

  /**
   * Constructs a new {@link Builder} with the provided settings.
   *
   * @param settings the settings to initialize the builder
   * @return the {@link Builder}
   */
  public static Builder withSettings(Map<String, Object> settings) {
    Assert.notEmpty(settings, "settings cannot be empty");
    return new Builder().settings((s) -> s.putAll(settings));
  }

  /**
   * A builder for {@link TokenSettings}.
   */
  public static final class Builder extends AbstractBuilder<TokenSettings, Builder> {

    private Builder() {
    }

    /**
     * Set the time-to-live for an authorization code. Must be greater than
     * {@code Duration.ZERO}. A maximum authorization code lifetime of 10 minutes is
     * RECOMMENDED.
     *
     * @param authorizationCodeTimeToLive the time-to-live for an authorization code
     * @return the {@link Builder} for further configuration
     */
    public Builder authorizationCodeTimeToLive(Duration authorizationCodeTimeToLive) {
      Assert.notNull(authorizationCodeTimeToLive, "authorizationCodeTimeToLive is required");
      Assert.isTrue(authorizationCodeTimeToLive.getSeconds() > 0,
              "authorizationCodeTimeToLive must be greater than Duration.ZERO");
      return setting(ConfigurationSettingNames.Token.AUTHORIZATION_CODE_TIME_TO_LIVE,
              authorizationCodeTimeToLive);
    }

    /**
     * Set the time-to-live for an access token. Must be greater than
     * {@code Duration.ZERO}.
     *
     * @param accessTokenTimeToLive the time-to-live for an access token
     * @return the {@link Builder} for further configuration
     */
    public Builder accessTokenTimeToLive(Duration accessTokenTimeToLive) {
      Assert.notNull(accessTokenTimeToLive, "accessTokenTimeToLive is required");
      Assert.isTrue(accessTokenTimeToLive.getSeconds() > 0,
              "accessTokenTimeToLive must be greater than Duration.ZERO");
      return setting(ConfigurationSettingNames.Token.ACCESS_TOKEN_TIME_TO_LIVE, accessTokenTimeToLive);
    }

    /**
     * Set the token format for an access token.
     *
     * @param accessTokenFormat the token format for an access token
     * @return the {@link Builder} for further configuration
     */
    public Builder accessTokenFormat(OAuth2TokenFormat accessTokenFormat) {
      Assert.notNull(accessTokenFormat, "accessTokenFormat is required");
      return setting(ConfigurationSettingNames.Token.ACCESS_TOKEN_FORMAT, accessTokenFormat);
    }

    /**
     * Set the time-to-live for a device code. Must be greater than
     * {@code Duration.ZERO}.
     *
     * @param deviceCodeTimeToLive the time-to-live for a device code
     * @return the {@link Builder} for further configuration
     */
    public Builder deviceCodeTimeToLive(Duration deviceCodeTimeToLive) {
      Assert.notNull(deviceCodeTimeToLive, "deviceCodeTimeToLive is required");
      Assert.isTrue(deviceCodeTimeToLive.getSeconds() > 0,
              "deviceCodeTimeToLive must be greater than Duration.ZERO");
      return setting(ConfigurationSettingNames.Token.DEVICE_CODE_TIME_TO_LIVE, deviceCodeTimeToLive);
    }

    /**
     * Set to {@code true} if refresh tokens are reused when returning the access
     * token response, or {@code false} if a new refresh token is issued.
     *
     * @param reuseRefreshTokens {@code true} to reuse refresh tokens, {@code false}
     * to issue new refresh tokens
     * @return the {@link Builder} for further configuration
     */
    public Builder reuseRefreshTokens(boolean reuseRefreshTokens) {
      return setting(ConfigurationSettingNames.Token.REUSE_REFRESH_TOKENS, reuseRefreshTokens);
    }

    /**
     * Set the time-to-live for a refresh token. Must be greater than
     * {@code Duration.ZERO}.
     *
     * @param refreshTokenTimeToLive the time-to-live for a refresh token
     * @return the {@link Builder} for further configuration
     */
    public Builder refreshTokenTimeToLive(Duration refreshTokenTimeToLive) {
      Assert.notNull(refreshTokenTimeToLive, "refreshTokenTimeToLive is required");
      Assert.isTrue(refreshTokenTimeToLive.getSeconds() > 0,
              "refreshTokenTimeToLive must be greater than Duration.ZERO");
      return setting(ConfigurationSettingNames.Token.REFRESH_TOKEN_TIME_TO_LIVE, refreshTokenTimeToLive);
    }

    /**
     * Sets the {@link SignatureAlgorithm JWS} algorithm for signing the
     * {@link OidcIdToken ID Token}.
     *
     * @param idTokenSignatureAlgorithm the {@link SignatureAlgorithm JWS} algorithm
     * for signing the {@link OidcIdToken ID Token}
     * @return the {@link Builder} for further configuration
     */
    public Builder idTokenSignatureAlgorithm(SignatureAlgorithm idTokenSignatureAlgorithm) {
      Assert.notNull(idTokenSignatureAlgorithm, "idTokenSignatureAlgorithm is required");
      return setting(ConfigurationSettingNames.Token.ID_TOKEN_SIGNATURE_ALGORITHM, idTokenSignatureAlgorithm);
    }

    /**
     * Set to {@code true} if access tokens must be bound to the client
     * {@code X509Certificate} received during client authentication when using the
     * {@code tls_client_auth} or {@code self_signed_tls_client_auth} method.
     *
     * @param x509CertificateBoundAccessTokens {@code true} if access tokens must be
     * bound to the client {@code X509Certificate}, {@code false} otherwise
     * @return the {@link Builder} for further configuration
     */
    public Builder x509CertificateBoundAccessTokens(boolean x509CertificateBoundAccessTokens) {
      return setting(ConfigurationSettingNames.Token.X509_CERTIFICATE_BOUND_ACCESS_TOKENS,
              x509CertificateBoundAccessTokens);
    }

    /**
     * Builds the {@link TokenSettings}.
     *
     * @return the {@link TokenSettings}
     */
    @Override
    public TokenSettings build() {
      return new TokenSettings(getSettings());
    }

  }

}

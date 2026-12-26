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

package infra.security.oauth2.server.authorization.web.authentication;

import org.jspecify.annotations.Nullable;

import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.function.Consumer;

import infra.http.converter.HttpMessageConverter;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.Authentication;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.OAuth2RefreshToken;
import infra.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import infra.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import infra.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationContext;
import infra.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.util.CollectionUtils;
import infra.web.ServerHttpExchange;

/**
 * An implementation of an {@link AuthenticationSuccessHandler} used for handling an
 * {@link OAuth2AccessTokenAuthenticationToken} and returning the
 * {@link OAuth2AccessTokenResponse Access Token Response}.
 *
 * @author Dmitriy Dubson
 * @see AuthenticationSuccessHandler
 * @see OAuth2AccessTokenResponseHttpMessageConverter
 */
public final class OAuth2AccessTokenResponseAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final HttpMessageConverter<OAuth2AccessTokenResponse> accessTokenResponseConverter = new OAuth2AccessTokenResponseHttpMessageConverter();

  private @Nullable Consumer<OAuth2AccessTokenAuthenticationContext> accessTokenResponseCustomizer;

  @Override
  public void onAuthenticationSuccess(ServerHttpExchange request, Authentication authentication) throws Exception {
    if (!(authentication instanceof OAuth2AccessTokenAuthenticationToken accessTokenAuthentication)) {
      if (this.logger.isErrorEnabled()) {
        this.logger.error("{} must be of type {} but was {}", Authentication.class.getSimpleName(),
                OAuth2AccessTokenAuthenticationToken.class.getName(), authentication.getClass().getName());
      }
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR,
              "Unable to process the access token response.", null);
      throw new OAuth2AuthenticationException(error);
    }

    OAuth2AccessToken accessToken = accessTokenAuthentication.getAccessToken();
    OAuth2RefreshToken refreshToken = accessTokenAuthentication.getRefreshToken();
    Map<String, Object> additionalParameters = accessTokenAuthentication.getAdditionalParameters();

    OAuth2AccessTokenResponse.Builder builder = OAuth2AccessTokenResponse.withToken(accessToken.getTokenValue())
            .tokenType(accessToken.getTokenType())
            .scopes(accessToken.getScopes());
    if (accessToken.getIssuedAt() != null && accessToken.getExpiresAt() != null) {
      builder.expiresIn(ChronoUnit.SECONDS.between(accessToken.getIssuedAt(), accessToken.getExpiresAt()));
    }
    if (refreshToken != null) {
      builder.refreshToken(refreshToken.getTokenValue());
    }
    if (CollectionUtils.isNotEmpty(additionalParameters)) {
      builder.additionalParameters(additionalParameters);
    }

    if (this.accessTokenResponseCustomizer != null) {
      OAuth2AccessTokenAuthenticationContext accessTokenAuthenticationContext =
              OAuth2AccessTokenAuthenticationContext.with(accessTokenAuthentication)
                      .accessTokenResponse(builder)
                      .build();
      this.accessTokenResponseCustomizer.accept(accessTokenAuthenticationContext);
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Customized access token response");
      }
    }

    OAuth2AccessTokenResponse accessTokenResponse = builder.build();
    accessTokenResponseConverter.write(accessTokenResponse, null, request.asHttpOutputMessage());
  }

  /**
   * Sets the {@code Consumer} providing access to the
   * {@link OAuth2AccessTokenAuthenticationContext} containing an
   * {@link OAuth2AccessTokenResponse.Builder} and additional context information.
   *
   * @param accessTokenResponseCustomizer the {@code Consumer} providing access to the
   * {@link OAuth2AccessTokenAuthenticationContext} containing an
   * {@link OAuth2AccessTokenResponse.Builder}
   */
  public void setAccessTokenResponseCustomizer(Consumer<OAuth2AccessTokenAuthenticationContext> accessTokenResponseCustomizer) {
    Assert.notNull(accessTokenResponseCustomizer, "accessTokenResponseCustomizer is required");
    this.accessTokenResponseCustomizer = accessTokenResponseCustomizer;
  }

}

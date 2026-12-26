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

package infra.security.oauth2.server.resource.web.authentication;

import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import infra.http.HttpHeaders;
import infra.security.core.Authentication;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.server.resource.authentication.DPoPAuthenticationToken;
import infra.security.web.authentication.AuthenticationConverter;
import infra.util.CollectionUtils;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Attempts to extract a DPoP-bound access token from {@link ServerHttpExchange} and then
 * converts it to a {@link DPoPAuthenticationToken} used for authenticating the
 * DPoP-protected resource request.
 *
 * @author Joe Grandja
 * @author Max Batischev
 * @see AuthenticationConverter
 * @see DPoPAuthenticationToken
 */
public final class DPoPAuthenticationConverter implements AuthenticationConverter {

  private static final Pattern AUTHORIZATION_PATTERN = Pattern.compile("^DPoP (?<token>[a-zA-Z0-9-._~+/]+=*)$",
          Pattern.CASE_INSENSITIVE);

  @Override
  public @Nullable Authentication convert(ServerHttpExchange request) {
    List<String> authorizationList = request.getHeaders(HttpHeaders.AUTHORIZATION);
    if (CollectionUtils.isEmpty(authorizationList)) {
      return null;
    }
    if (authorizationList.size() != 1) {
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST,
              "Found multiple Authorization headers.", null);
      throw new OAuth2AuthenticationException(error);
    }
    String authorization = authorizationList.get(0);
    if (!StringUtils.startsWithIgnoreCase(authorization, OAuth2AccessToken.TokenType.DPOP.getValue())) {
      return null;
    }
    Matcher matcher = AUTHORIZATION_PATTERN.matcher(authorization);
    if (!matcher.matches()) {
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "DPoP access token is malformed.",
              null);
      throw new OAuth2AuthenticationException(error);
    }
    String accessToken = matcher.group("token");
    List<String> dPoPProofList = request.getHeaders(OAuth2AccessToken.TokenType.DPOP.getValue());
    if (CollectionUtils.isEmpty(dPoPProofList) || dPoPProofList.size() != 1) {
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, "DPoP proof is missing or invalid.",
              null);
      throw new OAuth2AuthenticationException(error);
    }
    String dPoPProof = dPoPProofList.get(0);
    return new DPoPAuthenticationToken(accessToken, dPoPProof, request.getMethodAsString(),
            request.getRequestURL().toString());
  }

}

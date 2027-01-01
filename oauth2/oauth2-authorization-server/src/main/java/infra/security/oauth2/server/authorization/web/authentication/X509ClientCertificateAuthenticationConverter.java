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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.oauth2.server.authorization.web.authentication;

import org.jspecify.annotations.Nullable;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;

import infra.security.core.Authentication;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import infra.security.oauth2.server.authorization.web.OAuth2ClientAuthenticationFilter;
import infra.security.util.X509ClientCertificates;
import infra.security.web.authentication.AuthenticationConverter;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Attempts to extract a client {@code X509Certificate} chain from
 * {@link ServerHttpExchange} and then converts to an
 * {@link OAuth2ClientAuthenticationToken} used for authenticating the client using the
 * {@code tls_client_auth} or {@code self_signed_tls_client_auth} method.
 *
 * @author Joe Grandja
 * @see AuthenticationConverter
 * @see OAuth2ClientAuthenticationToken
 * @see OAuth2ClientAuthenticationFilter
 */
public final class X509ClientCertificateAuthenticationConverter implements AuthenticationConverter {

  @Override
  public @Nullable Authentication convert(ServerHttpExchange request) {
    X509Certificate[] clientCertificateChain = X509ClientCertificates.getChain(request);
    if (clientCertificateChain == null) {
      return null;
    }

    MultiValueMap<String, String> parameters = request.getParameters();

    // client_id (REQUIRED)
    String clientId = parameters.getFirst(OAuth2ParameterNames.CLIENT_ID);
    if (!StringUtils.hasText(clientId)) {
      return null;
    }

    List<String> clientIdParams = parameters.get(OAuth2ParameterNames.CLIENT_ID);
    if (clientIdParams == null || clientIdParams.size() != 1) {
      throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
    }

    Map<String, Object> additionalParameters = OAuth2EndpointUtils
            .getParametersIfMatchesAuthorizationCodeGrantRequest(request, OAuth2ParameterNames.CLIENT_ID);

    ClientAuthenticationMethod clientAuthenticationMethod = (clientCertificateChain.length == 1)
            ? ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH : ClientAuthenticationMethod.TLS_CLIENT_AUTH;

    return new OAuth2ClientAuthenticationToken(clientId, clientAuthenticationMethod, clientCertificateChain,
            additionalParameters);
  }

}

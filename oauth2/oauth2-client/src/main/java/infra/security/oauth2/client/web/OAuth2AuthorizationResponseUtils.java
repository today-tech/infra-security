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

package infra.security.oauth2.client.web;

import infra.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.util.MultiValueMap;
import infra.util.StringUtils;

/**
 * Utility methods for an OAuth 2.0 Authorization Response.
 *
 * @author Joe Grandja
 * @see OAuth2AuthorizationResponse
 */
final class OAuth2AuthorizationResponseUtils {

  private OAuth2AuthorizationResponseUtils() {
  }

  static boolean isAuthorizationResponse(MultiValueMap<String, String> request) {
    return isAuthorizationResponseSuccess(request) || isAuthorizationResponseError(request);
  }

  static boolean isAuthorizationResponseSuccess(MultiValueMap<String, String> request) {
    return StringUtils.hasText(request.getFirst(OAuth2ParameterNames.CODE))
            && StringUtils.hasText(request.getFirst(OAuth2ParameterNames.STATE));
  }

  static boolean isAuthorizationResponseError(MultiValueMap<String, String> request) {
    return StringUtils.hasText(request.getFirst(OAuth2ParameterNames.ERROR))
            && StringUtils.hasText(request.getFirst(OAuth2ParameterNames.STATE));
  }

  static OAuth2AuthorizationResponse convert(MultiValueMap<String, String> request, String redirectUri) {
    String code = request.getFirst(OAuth2ParameterNames.CODE);
    String errorCode = request.getFirst(OAuth2ParameterNames.ERROR);
    String state = request.getFirst(OAuth2ParameterNames.STATE);
    if (StringUtils.hasText(code)) {
      OAuth2AuthorizationResponse.Builder builder = OAuth2AuthorizationResponse.success(code)
              .redirectUri(redirectUri);
      if (state != null) {
        builder.state(state);
      }
      return builder.build();
    }
    if (!StringUtils.hasText(errorCode)) {
      errorCode = "unknown_error";
    }
    String errorDescription = request.getFirst(OAuth2ParameterNames.ERROR_DESCRIPTION);
    String errorUri = request.getFirst(OAuth2ParameterNames.ERROR_URI);
    OAuth2AuthorizationResponse.Builder builder = OAuth2AuthorizationResponse.error(errorCode)
            .redirectUri(redirectUri);
    if (errorDescription != null) {
      builder.errorDescription(errorDescription);
    }
    if (errorUri != null) {
      builder.errorUri(errorUri);
    }
    if (state != null) {
      builder.state(state);
    }
    return builder.build();
  }

}

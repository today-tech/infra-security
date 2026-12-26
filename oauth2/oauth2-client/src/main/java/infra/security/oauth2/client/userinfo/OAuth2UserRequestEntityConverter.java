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

package infra.security.oauth2.client.userinfo;

import java.net.URI;
import java.util.Collections;

import infra.core.conversion.Converter;
import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.http.MediaType;
import infra.http.RequestEntity;
import infra.util.Assert;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.core.AuthenticationMethod;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.util.LinkedMultiValueMap;
import infra.util.MultiValueMap;
import infra.web.util.UriComponentsBuilder;

/**
 * A {@link Converter} that converts the provided {@link OAuth2UserRequest} to a
 * {@link RequestEntity} representation of a request for the UserInfo Endpoint.
 *
 * @author Joe Grandja
 * @see Converter
 * @see OAuth2UserRequest
 * @see RequestEntity
 */
public class OAuth2UserRequestEntityConverter implements Converter<OAuth2UserRequest, RequestEntity<?>> {

  private static final MediaType DEFAULT_CONTENT_TYPE = MediaType
          .valueOf(MediaType.APPLICATION_FORM_URLENCODED_VALUE + ";charset=UTF-8");

  /**
   * Returns the {@link RequestEntity} used for the UserInfo Request.
   *
   * @param userRequest the user request
   * @return the {@link RequestEntity} used for the UserInfo Request
   */
  @Override
  public RequestEntity<?> convert(OAuth2UserRequest userRequest) {
    ClientRegistration clientRegistration = userRequest.getClientRegistration();
    String userInfoUri = clientRegistration.getProviderDetails().getUserInfoEndpoint().getUri();
    Assert.hasText(userInfoUri, "UserInfo Endpoint Uri is required");
    HttpMethod httpMethod = getHttpMethod(clientRegistration);
    HttpHeaders headers = HttpHeaders.forWritable();
    headers.setAccept(Collections.singletonList(MediaType.APPLICATION_JSON));
    URI uri = UriComponentsBuilder.forURIString(userInfoUri).build().toURI();

    RequestEntity<?> request;
    if (HttpMethod.POST.equals(httpMethod)) {
      headers.setContentType(DEFAULT_CONTENT_TYPE);
      MultiValueMap<String, String> formParameters = new LinkedMultiValueMap<>();
      formParameters.add(OAuth2ParameterNames.ACCESS_TOKEN, userRequest.getAccessToken().getTokenValue());
      request = new RequestEntity<>(formParameters, headers, httpMethod, uri);
    }
    else {
      headers.setBearerAuth(userRequest.getAccessToken().getTokenValue());
      request = new RequestEntity<>(headers, httpMethod, uri);
    }

    return request;
  }

  private HttpMethod getHttpMethod(ClientRegistration clientRegistration) {
    if (AuthenticationMethod.FORM
            .equals(clientRegistration.getProviderDetails().getUserInfoEndpoint().getAuthenticationMethod())) {
      return HttpMethod.POST;
    }
    return HttpMethod.GET;
  }

}

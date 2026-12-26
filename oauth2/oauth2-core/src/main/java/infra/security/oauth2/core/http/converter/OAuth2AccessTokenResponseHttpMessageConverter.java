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

package infra.security.oauth2.core.http.converter;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import infra.core.ParameterizedTypeReference;
import infra.core.conversion.Converter;
import infra.http.HttpInputMessage;
import infra.http.HttpOutputMessage;
import infra.http.MediaType;
import infra.http.converter.AbstractHttpMessageConverter;
import infra.http.converter.GenericHttpMessageConverter;
import infra.http.converter.HttpMessageConverter;
import infra.http.converter.HttpMessageNotReadableException;
import infra.http.converter.HttpMessageNotWritableException;
import infra.util.Assert;
import infra.security.oauth2.core.endpoint.DefaultMapOAuth2AccessTokenResponseConverter;
import infra.security.oauth2.core.endpoint.DefaultOAuth2AccessTokenResponseMapConverter;
import infra.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;

/**
 * A {@link HttpMessageConverter} for an {@link OAuth2AccessTokenResponse OAuth 2.0 Access
 * Token Response}.
 *
 * @author Joe Grandja
 * @see AbstractHttpMessageConverter
 * @see OAuth2AccessTokenResponse
 */
public class OAuth2AccessTokenResponseHttpMessageConverter
        extends AbstractHttpMessageConverter<OAuth2AccessTokenResponse> {

  private static final Charset DEFAULT_CHARSET = StandardCharsets.UTF_8;

  private static final ParameterizedTypeReference<Map<String, Object>> STRING_OBJECT_MAP = new ParameterizedTypeReference<>() {
  };

  private final GenericHttpMessageConverter<Object> jsonMessageConverter;

  private Converter<Map<String, Object>, OAuth2AccessTokenResponse> accessTokenResponseConverter = new DefaultMapOAuth2AccessTokenResponseConverter();

  private Converter<OAuth2AccessTokenResponse, Map<String, Object>> accessTokenResponseParametersConverter = new DefaultOAuth2AccessTokenResponseMapConverter();

  public OAuth2AccessTokenResponseHttpMessageConverter() {
    super(DEFAULT_CHARSET, MediaType.APPLICATION_JSON, new MediaType("application", "*+json"));
    GenericHttpMessageConverter<Object> converter = HttpMessageConverters.getJsonMessageConverter();
    Assert.notNull(converter, "Unable to locate a supported JSON message converter");
    this.jsonMessageConverter = converter;
  }

  @Override
  protected boolean supports(Class<?> clazz) {
    return OAuth2AccessTokenResponse.class.isAssignableFrom(clazz);
  }

  @Override
  @SuppressWarnings("unchecked")
  protected OAuth2AccessTokenResponse readInternal(Class<? extends OAuth2AccessTokenResponse> clazz,
          HttpInputMessage inputMessage) throws HttpMessageNotReadableException {
    try {
      Map<String, Object> tokenResponseParameters = (Map<String, Object>) this.jsonMessageConverter
              .read(STRING_OBJECT_MAP.getType(), null, inputMessage);
      return this.accessTokenResponseConverter.convert(tokenResponseParameters);
    }
    catch (Exception ex) {
      throw new HttpMessageNotReadableException(
              "An error occurred reading the OAuth 2.0 Access Token Response: " + ex.getMessage(), ex,
              inputMessage);
    }
  }

  @Override
  protected void writeInternal(OAuth2AccessTokenResponse tokenResponse, HttpOutputMessage outputMessage)
          throws HttpMessageNotWritableException {
    try {
      Map<String, Object> tokenResponseParameters = this.accessTokenResponseParametersConverter
              .convert(tokenResponse);
      this.jsonMessageConverter.write(tokenResponseParameters, STRING_OBJECT_MAP.getType(),
              MediaType.APPLICATION_JSON, outputMessage);
    }
    catch (Exception ex) {
      throw new HttpMessageNotWritableException(
              "An error occurred writing the OAuth 2.0 Access Token Response: " + ex.getMessage(), ex);
    }
  }

  /**
   * Sets the {@link Converter} used for converting the OAuth 2.0 Access Token Response
   * parameters to an {@link OAuth2AccessTokenResponse}.
   *
   * @param accessTokenResponseConverter the {@link Converter} used for converting to an
   * {@link OAuth2AccessTokenResponse}
   */
  public final void setAccessTokenResponseConverter(
          Converter<Map<String, Object>, OAuth2AccessTokenResponse> accessTokenResponseConverter) {
    Assert.notNull(accessTokenResponseConverter, "accessTokenResponseConverter is required");
    this.accessTokenResponseConverter = accessTokenResponseConverter;
  }

  /**
   * Sets the {@link Converter} used for converting the
   * {@link OAuth2AccessTokenResponse} to a {@code Map} representation of the OAuth 2.0
   * Access Token Response parameters.
   *
   * @param accessTokenResponseParametersConverter the {@link Converter} used for
   * converting to a {@code Map} representation of the Access Token Response parameters
   */
  public final void setAccessTokenResponseParametersConverter(
          Converter<OAuth2AccessTokenResponse, Map<String, Object>> accessTokenResponseParametersConverter) {
    Assert.notNull(accessTokenResponseParametersConverter, "accessTokenResponseParametersConverter is required");
    this.accessTokenResponseParametersConverter = accessTokenResponseParametersConverter;
  }

}

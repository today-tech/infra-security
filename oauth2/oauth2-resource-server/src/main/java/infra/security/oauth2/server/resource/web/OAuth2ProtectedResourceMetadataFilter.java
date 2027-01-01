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

package infra.security.oauth2.server.resource.web;

import org.jspecify.annotations.Nullable;

import java.util.Map;
import java.util.function.Consumer;

import infra.core.ParameterizedTypeReference;
import infra.http.HttpMethod;
import infra.http.MediaType;
import infra.http.converter.GenericHttpMessageConverter;
import infra.http.converter.HttpMessageNotWritableException;
import infra.http.converter.json.GsonHttpMessageConverter;
import infra.http.converter.json.JacksonJsonHttpMessageConverter;
import infra.http.converter.json.JsonbHttpMessageConverter;
import infra.http.uri.UriComponentsBuilder;
import infra.security.oauth2.server.resource.OAuth2ProtectedResourceMetadata;
import infra.security.web.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.util.ClassUtils;
import infra.util.StringUtils;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * A {@code Filter} that processes OAuth 2.0 Protected Resource Metadata Requests.
 *
 * @author Joe Grandja
 * @see OAuth2ProtectedResourceMetadata
 * @see <a target="_blank" href=
 * "https://www.rfc-editor.org/rfc/rfc9728.html#section-3.1">3.1. Protected Resource
 * Metadata Request</a>
 */
public final class OAuth2ProtectedResourceMetadataFilter implements Filter {

  private static final ParameterizedTypeReference<Map<String, Object>> STRING_OBJECT_MAP = new ParameterizedTypeReference<>() {
  };

  private static final @Nullable GenericHttpMessageConverter<Object> JSON_MESSAGE_CONVERTER = HttpMessageConverters
          .getJsonMessageConverter();

  /**
   * The default endpoint {@code URI} for OAuth 2.0 Protected Resource Metadata
   * requests.
   */
  static final String DEFAULT_OAUTH2_PROTECTED_RESOURCE_METADATA_ENDPOINT_URI = "/.well-known/oauth-protected-resource";

  private final RequestMatcher requestMatcher = PathPatternRequestMatcher.withDefaults()
          .matcher(HttpMethod.GET, DEFAULT_OAUTH2_PROTECTED_RESOURCE_METADATA_ENDPOINT_URI.concat("/**")).withinApplication();

  private Consumer<OAuth2ProtectedResourceMetadata.Builder> protectedResourceMetadataCustomizer = (
          protectedResourceMetadata) -> {
  };

  /**
   * Sets the {@code Consumer} providing access to the
   * {@link OAuth2ProtectedResourceMetadata.Builder} allowing the ability to customize
   * the claims of the Resource Server's configuration.
   *
   * @param protectedResourceMetadataCustomizer the {@code Consumer} providing access to
   * the {@link OAuth2ProtectedResourceMetadata.Builder}
   */
  public void setProtectedResourceMetadataCustomizer(
          Consumer<OAuth2ProtectedResourceMetadata.Builder> protectedResourceMetadataCustomizer) {
    Assert.notNull(protectedResourceMetadataCustomizer, "protectedResourceMetadataCustomizer is required");
    this.protectedResourceMetadataCustomizer = protectedResourceMetadataCustomizer;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.requestMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }

    OAuth2ProtectedResourceMetadata.Builder builder = OAuth2ProtectedResourceMetadata.builder()
            .resource(resolveResourceIdentifier(request))
            .bearerMethod("header")
            .tlsClientCertificateBoundAccessTokens(true);

    this.protectedResourceMetadataCustomizer.accept(builder);

    OAuth2ProtectedResourceMetadata protectedResourceMetadata = builder.build();

    try {
      GenericHttpMessageConverter<Object> converter = JSON_MESSAGE_CONVERTER;
      Assert.state(converter != null, "No JSON message converter available");
      converter.write(protectedResourceMetadata.getClaims(), STRING_OBJECT_MAP.getType(), MediaType.APPLICATION_JSON, request.asHttpOutputMessage());
    }
    catch (Exception ex) {
      throw new HttpMessageNotWritableException(
              "An error occurred writing the OAuth 2.0 Protected Resource Metadata: " + ex.getMessage(), ex);
    }
  }

  private static String resolveResourceIdentifier(ServerHttpExchange request) {
    // Resolve Resource Identifier dynamically from request
    String path = request.getRequestURI();
    if (!StringUtils.hasText(path)) {
      path = "";
    }
    else {
      path = path.replace(DEFAULT_OAUTH2_PROTECTED_RESOURCE_METADATA_ENDPOINT_URI, "");
    }

    // @formatter:off
		return UriComponentsBuilder.forURIString(UrlUtils.buildFullRequestUrl(request))
				.replacePath(path)
				.replaceQuery(null)
				.fragment(null)
				.build()
				.toUriString();
		// @formatter:on
  }

  private static final class HttpMessageConverters {

    private static final boolean jacksonPresent;

    private static final boolean gsonPresent;

    private static final boolean jsonbPresent;

    static {
      ClassLoader classLoader = HttpMessageConverters.class.getClassLoader();
      jacksonPresent = ClassUtils.isPresent("tools.jackson.databind.json.JsonMapper", classLoader);
      gsonPresent = ClassUtils.isPresent("com.google.gson.Gson", classLoader);
      jsonbPresent = ClassUtils.isPresent("jakarta.json.bind.Jsonb", classLoader);
    }

    private HttpMessageConverters() {
    }

    private static @Nullable GenericHttpMessageConverter<Object> getJsonMessageConverter() {
      if (jacksonPresent) {
        return new GenericHttpMessageConverterAdapter<>(new JacksonJsonHttpMessageConverter());
      }
      if (gsonPresent) {
        return new GsonHttpMessageConverter();
      }
      if (jsonbPresent) {
        return new JsonbHttpMessageConverter();
      }
      return null;
    }

  }

}

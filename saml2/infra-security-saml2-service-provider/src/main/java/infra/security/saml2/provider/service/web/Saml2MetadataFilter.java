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

package infra.security.saml2.provider.service.web;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import infra.http.HttpHeaders;
import infra.http.HttpStatus;
import infra.util.Assert;
import infra.security.saml2.Saml2Exception;
import infra.security.saml2.provider.service.metadata.Saml2MetadataResolver;
import infra.security.saml2.provider.service.metadata.Saml2MetadataResponse;
import infra.security.saml2.provider.service.metadata.Saml2MetadataResponseResolver;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * A {@link infra.web.Filter} that returns the metadata for a Relying Party
 *
 * @author Jakub Kubrynski
 * @author Josh Cummings
 */
public final class Saml2MetadataFilter implements Filter {

  public static final String DEFAULT_METADATA_FILE_NAME = "saml-{registrationId}-metadata.xml";

  private final Saml2MetadataResponseResolver metadataResolver;

  public Saml2MetadataFilter(RelyingPartyRegistrationResolver relyingPartyRegistrationResolver,
          Saml2MetadataResolver saml2MetadataResolver) {
    Assert.notNull(relyingPartyRegistrationResolver, "relyingPartyRegistrationResolver is required");
    Assert.notNull(saml2MetadataResolver, "saml2MetadataResolver is required");
    this.metadataResolver = new Saml2MetadataResponseResolverAdapter(relyingPartyRegistrationResolver, saml2MetadataResolver);
  }

  /**
   * Constructs an instance of {@link Saml2MetadataFilter} using the provided
   * parameters. The {@link #metadataResolver} field will be initialized with a
   * {@link DefaultRelyingPartyRegistrationResolver} instance using the provided
   * {@link RelyingPartyRegistrationRepository}
   *
   * @param relyingPartyRegistrationRepository the
   * {@link RelyingPartyRegistrationRepository} to use
   * @param saml2MetadataResolver the {@link Saml2MetadataResolver} to use
   */
  public Saml2MetadataFilter(RelyingPartyRegistrationRepository relyingPartyRegistrationRepository,
          Saml2MetadataResolver saml2MetadataResolver) {
    this(new DefaultRelyingPartyRegistrationResolver(relyingPartyRegistrationRepository), saml2MetadataResolver);
  }

  /**
   * Constructs an instance of {@link Saml2MetadataFilter}
   *
   * @param metadataResponseResolver the strategy for producing metadata
   */
  public Saml2MetadataFilter(Saml2MetadataResponseResolver metadataResponseResolver) {
    this.metadataResolver = metadataResponseResolver;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    Saml2MetadataResponse metadata;
    try {
      metadata = this.metadataResolver.resolve(request);
    }
    catch (Saml2Exception ex) {
      request.setStatus(HttpStatus.UNAUTHORIZED);
      return;
    }
    if (metadata == null) {
      chain.doFilter(request);
      return;
    }
    writeMetadataToResponse(request, metadata);
  }

  private void writeMetadataToResponse(ServerHttpExchange response, Saml2MetadataResponse metadata) throws IOException {
    response.setContentType("application/samlmetadata+xml;charset=UTF-8");
    String format = "attachment; filename=\"%s\"; filename*=UTF-8''%s";
    String fileName = metadata.getFileName();
    String encodedFileName = URLEncoder.encode(fileName, StandardCharsets.UTF_8);
    response.setHeader(HttpHeaders.CONTENT_DISPOSITION, String.format(format, fileName, encodedFileName));
    response.setContentLength(metadata.getMetadata().getBytes(StandardCharsets.UTF_8).length);
    response.getWriter().write(metadata.getMetadata());
  }

  /**
   * Set the {@link RequestMatcher} that determines whether this filter should handle
   * the incoming {@link ServerHttpExchange}
   *
   * @param requestMatcher the {@link RequestMatcher} to identify requests for metadata
   */
  public void setRequestMatcher(RequestMatcher requestMatcher) {
    Assert.notNull(requestMatcher, "requestMatcher is required");
    Assert.isInstanceOf(Saml2MetadataResponseResolverAdapter.class, this.metadataResolver,
            "a Saml2MetadataResponseResolver and RequestMatcher cannot be both set on this filter. Please set the request matcher on the Saml2MetadataResponseResolver itself.");
    ((Saml2MetadataResponseResolverAdapter) this.metadataResolver).setRequestMatcher(requestMatcher);
  }

  /**
   * Sets the metadata filename template containing the {@code {registrationId}}
   * template variable.
   *
   * <p>
   * The default value is {@code saml-{registrationId}-metadata.xml}
   *
   * @param metadataFilename metadata filename, must contain a {registrationId}
   */
  public void setMetadataFilename(String metadataFilename) {
    Assert.hasText(metadataFilename, "metadataFilename cannot be empty");
    Assert.isTrue(metadataFilename.contains("{registrationId}"),
            "metadataFilename must contain a {registrationId} match variable");
    Assert.isInstanceOf(Saml2MetadataResponseResolverAdapter.class, this.metadataResolver,
            "a Saml2MetadataResponseResolver and file name cannot be both set on this filter. Please set the file name on the Saml2MetadataResponseResolver itself.");
    ((Saml2MetadataResponseResolverAdapter) this.metadataResolver).setMetadataFilename(metadataFilename);
  }

  private static final class Saml2MetadataResponseResolverAdapter implements Saml2MetadataResponseResolver {

    private final RelyingPartyRegistrationResolver registrations;

    private RequestMatcher requestMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher("/saml2/service-provider-metadata/{registrationId}");

    private final Saml2MetadataResolver metadataResolver;

    private String metadataFilename = DEFAULT_METADATA_FILE_NAME;

    Saml2MetadataResponseResolverAdapter(RelyingPartyRegistrationResolver registrations,
            Saml2MetadataResolver metadataResolver) {
      this.registrations = registrations;
      this.metadataResolver = metadataResolver;
    }

    @Override
    public @Nullable Saml2MetadataResponse resolve(ServerHttpExchange request) {
      RequestMatcher.MatchResult matcher = this.requestMatcher.matcher(request);
      if (!matcher.isMatch()) {
        return null;
      }
      String registrationId = matcher.getVariables().get("registrationId");
      RelyingPartyRegistration relyingPartyRegistration = this.registrations.resolve(request, registrationId);
      if (relyingPartyRegistration == null) {
        throw new Saml2Exception("registration not found");
      }
      registrationId = relyingPartyRegistration.getRegistrationId();
      String metadata = this.metadataResolver.resolve(relyingPartyRegistration);
      String fileName = this.metadataFilename.replace("{registrationId}", registrationId);
      return new Saml2MetadataResponse(metadata, fileName);
    }

    void setRequestMatcher(RequestMatcher requestMatcher) {
      Assert.notNull(requestMatcher, "requestMatcher is required");
      this.requestMatcher = requestMatcher;
    }

    void setMetadataFilename(String metadataFilename) {
      Assert.hasText(metadataFilename, "metadataFilename cannot be empty");
      Assert.isTrue(metadataFilename.contains("{registrationId}"),
              "metadataFilename must contain a {registrationId} match variable");
      this.metadataFilename = metadataFilename;
    }

  }

}

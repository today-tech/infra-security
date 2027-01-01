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

package infra.security.saml2.provider.service.registration;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

import infra.http.HttpInputMessage;
import infra.http.HttpOutputMessage;
import infra.http.MediaType;
import infra.http.converter.HttpMessageConverter;
import infra.http.converter.HttpMessageNotReadableException;
import infra.http.converter.HttpMessageNotWritableException;
import infra.security.saml2.core.OpenSamlInitializationService;

/**
 * An {@link HttpMessageConverter} that takes an {@code IDPSSODescriptor} in an HTTP
 * response and converts it into a {@link RelyingPartyRegistration.Builder}.
 * <p>
 * The converter delegates to {@link RelyingPartyRegistrations#fromMetadata(java.io.InputStream)}.
 * To build a {@link RelyingPartyRegistration} from an identity provider's metadata
 * endpoint, register the converter with a {@code RestClient} from {@code infra-restclient}:
 *
 * <pre>{@code
 * RestClient rest = RestClient.builder()
 *     .configureMessageConverters(converters -> converters.addCustomConverter(
 *         new OpenSamlRelyingPartyRegistrationBuilderHttpMessageConverter()))
 *     .build();
 * RelyingPartyRegistration registration = rest.get()
 *     .uri("https://idp.example.org/metadata")
 *     .retrieve()
 *     .requiredBody(RelyingPartyRegistration.Builder.class)
 *     .registrationId("registration-id")
 *     .build();
 * }</pre>
 *
 * The metadata configures the asserting party (IdP). Use the builder to supply
 * relying party (SP) settings before adding the registration to a
 * {@link RelyingPartyRegistrationRepository}.
 *
 * @author Josh Cummings
 */
public class OpenSamlRelyingPartyRegistrationBuilderHttpMessageConverter
        implements HttpMessageConverter<RelyingPartyRegistration.Builder> {

  static {
    OpenSamlInitializationService.initialize();
  }

  @Override
  public boolean canRead(Class<?> clazz, @Nullable MediaType mediaType) {
    return RelyingPartyRegistration.Builder.class.isAssignableFrom(clazz);
  }

  @Override
  public boolean canWrite(Class<?> clazz, @Nullable MediaType mediaType) {
    return false;
  }

  @Override
  public List<MediaType> getSupportedMediaTypes() {
    return Arrays.asList(MediaType.APPLICATION_XML, MediaType.TEXT_XML);
  }

  @Override
  public RelyingPartyRegistration.Builder read(Class<? extends RelyingPartyRegistration.Builder> clazz,
          HttpInputMessage inputMessage) throws IOException, HttpMessageNotReadableException {
    return RelyingPartyRegistrations.fromMetadata(inputMessage.getBody());
  }

  @Override
  public void write(RelyingPartyRegistration.Builder builder, @Nullable MediaType contentType,
          HttpOutputMessage outputMessage) throws HttpMessageNotWritableException {
    throw new HttpMessageNotWritableException("This converter cannot write a RelyingPartyRegistration.Builder");
  }

}

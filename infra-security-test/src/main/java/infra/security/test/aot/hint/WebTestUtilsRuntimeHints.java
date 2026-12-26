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

package infra.security.test.aot.hint;

import org.jspecify.annotations.Nullable;

import infra.aot.hint.MemberCategory;
import infra.aot.hint.RuntimeHints;
import infra.aot.hint.RuntimeHintsRegistrar;
import infra.aot.hint.TypeReference;
import infra.security.web.FilterChainProxy;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.csrf.CsrfFilter;
import infra.util.ClassUtils;

/**
 * {@link RuntimeHintsRegistrar} implementation that register runtime hints for
 * {@link infra.security.test.web.support.WebTestUtils}.
 *
 * @author Marcus da Coregio
 */
class WebTestUtilsRuntimeHints implements RuntimeHintsRegistrar {

  @Override
  public void registerHints(RuntimeHints hints, @Nullable ClassLoader classLoader) {
    if (!ClassUtils.isPresent("infra.web.Filter", classLoader)) {
      return;
    }
    registerFilterChainProxyHints(hints);
    registerSecurityContextRepositoryHints(hints);
    registerCsrfTokenRepositoryHints(hints);
  }

  private void registerFilterChainProxyHints(RuntimeHints hints) {
    hints.reflection().registerType(FilterChainProxy.class, MemberCategory.INVOKE_DECLARED_METHODS);
    hints.reflection()
            .registerType(TypeReference
                            .of("infra.security.config.annotation.web.configuration.WebMvcSecurityConfiguration$CompositeFilterChainProxy"),
                    MemberCategory.INVOKE_DECLARED_METHODS);
    hints.reflection()
            .registerType(TypeReference
                            .of("infra.security.config.annotation.web.configuration.WebSecurityConfiguration$CompositeFilterChainProxy"),
                    MemberCategory.INVOKE_DECLARED_METHODS);
  }

  private void registerCsrfTokenRepositoryHints(RuntimeHints hints) {
    hints.reflection().registerType(CsrfFilter.class, MemberCategory.ACCESS_DECLARED_FIELDS);
  }

  private void registerSecurityContextRepositoryHints(RuntimeHints hints) {
    hints.reflection().registerType(SecurityContextHolderFilter.class, MemberCategory.ACCESS_DECLARED_FIELDS);
  }

}

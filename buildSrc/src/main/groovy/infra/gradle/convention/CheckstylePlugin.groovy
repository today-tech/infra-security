/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations under
 * the License.
 */

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.gradle.convention

import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.plugins.JavaBasePlugin
import org.gradle.api.plugins.quality.Checkstyle

/**
 * Adds and configures Checkstyle plugin.
 *
 * @author Vedran Pavic
 */
class CheckstylePlugin implements Plugin<Project> {

  @Override
  void apply(Project project) {
    project.plugins.withType(JavaBasePlugin) {
      def checkstyleDir = project.rootProject.file('src/checkstyle')
      if (checkstyleDir.isDirectory()) {
        project.pluginManager.apply('checkstyle')
        project.checkstyle.toolVersion = '14.5.0'
        project.checkstyle.configDirectory.set(checkstyleDir)
        project.tasks.withType(Checkstyle).configureEach {
          maxHeapSize.set('1g')
        }
      }
    }
  }

}
